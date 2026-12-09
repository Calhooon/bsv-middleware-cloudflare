//! Server-to-client refund payments via BRC-29.
//!
//! This module provides high-level functions that create a
//! BSV transaction paying the client back when a service fails after accepting
//! payment. The transaction is broadcast via the configured storage server and
//! returned as AtomicBEEF for the client to internalize.
//!
//! Three-step flow:
//!   1. `createAction` → storage server returns unsigned template + UTXO selection
//!   2. Sign locally → derive keys, compute BIP-143 sighash, build P2PKH unlock
//!   3. `processAction` → broadcast signed tx, get confirmation
//!
//! The result is an `AtomicBEEF` envelope that the client can pass to
//! `internalizeAction` to receive the refunded funds.
//!
//! Every refund but [`issue_refund`]'s pays under a derivation known before
//! the call, so a door that did not receive the storage server's answer can
//! rebuild the refund's receipt: [`issue_refund_from_payment`] pays under
//! [`refund_derivation`] of the payment, rebuilt by [`recover_refund`];
//! [`issue_refund_with_derivation`] pays under the door's saved derivation,
//! rebuilt by [`recover_refund_by_derivation`].

//!
//! The pure half (the client's receiving key, the template signer) is
//! `bsv_middleware_core::refund`; [`signer`] is re-exported at its 0.3 path.

pub use bsv_middleware_core::refund::signer;

mod derivation;
mod payment;
mod recover;
pub use derivation::refund_derivation;

pub use payment::{
    issue_refund_from_payment, largest_full_refund, payment_refund_fee, recover_refund,
    refund_status, InputUnavailableReason, PaymentOutpoint, PaymentRefundError, RefundStatus,
    REFUND_FEE_RATE_SATS_PER_KB, REFUND_UNLOCK_BYTES,
};
use recover::{recover_with, Wanted};

use bsv_middleware_core::refund::refund_locking_script;
use bsv_sdk::auth::utils::create_nonce;
use bsv_sdk::primitives::{to_base64, PrivateKey};
use bsv_sdk::wallet::ProtoWallet;

/// Information about a completed refund, returned to the caller for inclusion
/// in the HTTP response to the client.
#[derive(Debug, Clone)]
pub struct RefundInfo {
    /// Base64-encoded AtomicBEEF transaction for the client to internalize.
    pub transaction: String,
    /// The derivation prefix (base64) the refund pays the client under. For
    /// a refund from a payment, [`refund_derivation`]'s prefix of the
    /// payment's outpoint.
    pub derivation_prefix: String,
    /// The derivation suffix (base64) the refund pays the client under. For
    /// a refund from a payment, [`refund_derivation`]'s suffix of the
    /// payment's outpoint.
    pub derivation_suffix: String,
    /// Server's identity public key (66-char hex compressed).
    pub sender_identity_key: String,
    /// Amount refunded in satoshis.
    pub satoshis: u64,
    /// Transaction ID of the refund (64-char hex).
    pub txid: String,
}

/// Errors that can occur during refund issuance.
#[derive(Debug)]
pub enum RefundError {
    /// Key derivation failed (invalid keys, nonce creation, etc.)
    KeyDerivation(String),
    /// createAction call to storage server failed.
    CreateAction(String),
    /// Local transaction signing failed.
    Signing(String),
    /// processAction call to storage server failed, or the server answered
    /// the refund `failed`. The server may hold the refund and send it.
    /// `bsv-wallet-infra-cloudflare` answers `failed` for a refund its own
    /// check refused before any broadcast, and does not broadcast it; this
    /// crate reads the server's answer, not what the server did.
    ProcessAction(String),
    /// BEEF envelope construction failed. Answered by [`issue_refund`] and
    /// [`issue_refund_with_derivation`] alone, before `processAction`: the
    /// refund was not sent. No recovery answers it: a refund that stands
    /// and whose receipt cannot be assembled is
    /// [`PaymentRefundError::RefundStands`].
    BeefConstruction(String),
}

impl std::fmt::Display for RefundError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RefundError::KeyDerivation(msg) => write!(f, "Key derivation: {}", msg),
            RefundError::CreateAction(msg) => write!(f, "createAction: {}", msg),
            RefundError::Signing(msg) => write!(f, "Signing: {}", msg),
            RefundError::ProcessAction(msg) => write!(f, "processAction: {}", msg),
            RefundError::BeefConstruction(msg) => write!(f, "BEEF construction: {}", msg),
        }
    }
}

/// Create a refund transaction paying the client back.
///
/// # Arguments
///
/// * `server_key` - Server's private key (64-char hex)
/// * `client_identity_key` - Client's identity public key (66-char hex)
/// * `satoshis` - Amount to refund
/// * `description` - Human-readable reason for the refund
/// * `originator` - Nonce originator string (agent name)
/// * `storage_url` - Storage server URL to use for `internalizeAction`.
///   If `None`, falls back to `https://storage.babbage.systems`.
///
/// # Returns
///
/// `RefundInfo` containing the AtomicBEEF transaction and derivation info
/// that the client needs to internalize the refund.
///
/// # Superseded
///
/// SUPERSEDED by [`issue_refund_from_payment`] for a refund of a payment,
/// and by [`issue_refund_with_derivation`] for a refund from the server's
/// own coins. This function makes its derivation inside the call and
/// returns it only on `Ok`; the two others use a derivation known before
/// the call, and [`recover_refund`] and [`recover_refund_by_derivation`]
/// rebuild their receipts.
///
/// # Errors
///
/// The AtomicBEEF is built before `processAction`:
/// [`RefundError::BeefConstruction`] MEANS THE REFUND WAS NOT SENT (the
/// action is aborted, best effort). `processAction`'s answer is read as
/// [`issue_refund_from_payment`] reads it: a refund the server answers
/// `failed` returns no receipt but [`RefundError::ProcessAction`], in the
/// server's words. [`RefundError::ProcessAction`] MEANS IT MAY HAVE BEEN
/// SENT: this function has no recovery, so the door holds the claim (the
/// refund is owed and may stand) and does not issue another for it.
pub async fn issue_refund(
    server_key: &str,
    client_identity_key: &str,
    satoshis: u64,
    description: &str,
    originator: &str,
    storage_url: Option<&str>,
) -> Result<RefundInfo, RefundError> {
    // 1. Create wallet and derive client's receiving key
    let private_key = PrivateKey::from_hex(server_key)
        .map_err(|e| RefundError::KeyDerivation(format!("Invalid server key: {}", e)))?;
    let wallet = ProtoWallet::new(Some(private_key.clone()));
    let server_identity = wallet.identity_key().to_hex();

    let refund_prefix = create_nonce(&wallet, None, Some(originator))
        .await
        .map_err(|e| RefundError::KeyDerivation(format!("Nonce creation: {}", e)))?;
    let mut suffix_bytes = [0u8; 32];
    getrandom::getrandom(&mut suffix_bytes)
        .map_err(|e| RefundError::KeyDerivation(format!("RNG: {}", e)))?;
    let refund_suffix = to_base64(&suffix_bytes);

    let locking_script =
        refund_locking_script(&wallet, client_identity_key, &refund_prefix, &refund_suffix)
            .map_err(|e| RefundError::KeyDerivation(e.0))?;

    // 2. Create refund transaction via storage server
    let (client, auth) = payment::connect(private_key, &server_identity, storage_url)
        .await
        .map_err(RefundError::CreateAction)?;
    let mut storage = payment::Remote { client, auth };
    let (txid, beef_bytes) = refund_from_coins(
        &mut storage,
        &wallet,
        &locking_script,
        satoshis,
        description,
        &[],
    )
    .await?;

    Ok(RefundInfo {
        transaction: to_base64(&beef_bytes),
        derivation_prefix: refund_prefix,
        derivation_suffix: refund_suffix,
        sender_identity_key: server_identity,
        satoshis,
        txid,
    })
}

/// [`issue_refund`] under a derivation the door chose: the refund pays the
/// client's BRC-29 key for (the server as sender, `derivation_prefix`,
/// `derivation_suffix`), and its action carries the label
/// `refund derivation <prefix in lowercase hex> <suffix in lowercase hex>`
/// (the bytes each half decodes to), so [`recover_refund_by_derivation`]
/// finds it.
///
/// THE DOOR CHOOSES THE DERIVATION AND SAVES IT BEFORE THE CALL: two
/// strings of standard base64 (padded, as written back), each of 1 to 64
/// bytes, fresh for each refund (32 random bytes each, for example).
/// Anything else is [`RefundError::KeyDerivation`], before any call.
/// `originator` is not used. With the derivation saved, a door that did not
/// receive the answer rebuilds the receipt with
/// [`recover_refund_by_derivation`].
///
/// The steps and the errors are [`issue_refund`]'s: the AtomicBEEF is built
/// before `processAction`, so [`RefundError::BeefConstruction`] means the
/// refund was not sent; a failed `processAction` call, or a `failed`
/// answer for the refund, is [`RefundError::ProcessAction`], which means
/// it may have been sent. AFTER [`RefundError::ProcessAction`] THE DOOR
/// CALLS [`recover_refund_by_derivation`] with the saved derivation: a
/// receipt means the refund was taken; [`PaymentRefundError::RefundStands`]
/// means it stands, and the door issues no other; `Ok(None)` means no
/// refund under it was ever handed to the server, and the door's contract
/// (below) decides. A refund the server answered `failed` after it was
/// handed over stands for good on this path: the door holds its claim (an
/// unpaid refund, never a second payment). A refund of a payment is made
/// with [`issue_refund_from_payment`], which needs no saved derivation and
/// where a second issue spends the same output and cannot pay twice.
///
/// THE DOOR'S CONTRACT (stated in the README's Refunds section, "The
/// door's contract"): every recovery's answer holds under two conditions.
/// (i) The storage server lists every `failed` action under the
/// reference's failed-actions label and holds a refund it may still send
/// at a status one of the two listings returns, as
/// `bsv-wallet-infra-cloudflare` 0.7.11 and later does. (ii) The caller
/// serializes issue and recovery per refund: it issues again only when no
/// earlier issue of this refund can still be running, holds one claim per
/// refund, and bounds how often it issues one refund again (a handful of
/// attempts, far below 200; after its bound it holds its claim and issues
/// nothing more by itself). On [`recover_refund_by_derivation`]'s `Ok(None)` a door MAY
/// issue again under a NEW derivation ONLY UNDER BOTH CONDITIONS. It is
/// advised to hold the claim and refund from the payment
/// ([`issue_refund_from_payment`] with [`recover_refund`]), where a second
/// issue spends the same output and cannot pay twice: the recovery by
/// derivation is for recovering a receipt.
#[allow(clippy::too_many_arguments)]
pub async fn issue_refund_with_derivation(
    server_key: &str,
    client_identity_key: &str,
    satoshis: u64,
    description: &str,
    originator: &str,
    storage_url: Option<&str>,
    derivation_prefix: &str,
    derivation_suffix: &str,
) -> Result<RefundInfo, RefundError> {
    let _ = originator;
    let label = derivation::derivation_label(derivation_prefix, derivation_suffix)
        .map_err(RefundError::KeyDerivation)?;
    let private_key = PrivateKey::from_hex(server_key)
        .map_err(|e| RefundError::KeyDerivation(format!("Invalid server key: {}", e)))?;
    let wallet = ProtoWallet::new(Some(private_key.clone()));
    let server_identity = wallet.identity_key().to_hex();
    let locking_script = refund_locking_script(
        &wallet,
        client_identity_key,
        derivation_prefix,
        derivation_suffix,
    )
    .map_err(|e| RefundError::KeyDerivation(e.0))?;

    let (client, auth) = payment::connect(private_key, &server_identity, storage_url)
        .await
        .map_err(RefundError::CreateAction)?;
    let mut storage = payment::Remote { client, auth };
    let (txid, beef_bytes) = refund_from_coins(
        &mut storage,
        &wallet,
        &locking_script,
        satoshis,
        description,
        &[label],
    )
    .await?;
    Ok(RefundInfo {
        transaction: to_base64(&beef_bytes),
        derivation_prefix: derivation_prefix.to_string(),
        derivation_suffix: derivation_suffix.to_string(),
        sender_identity_key: server_identity,
        satoshis,
        txid,
    })
}

/// The receipt of the refund [`issue_refund_with_derivation`] made under
/// `derivation_prefix` and `derivation_suffix`, rebuilt from what the
/// storage server holds: the same refund its `Ok` returns (txid,
/// derivation, amount, sender). Its AtomicBEEF may differ from `Ok`'s
/// bytes: once the refund is mined it carries the refund's own proof.
///
/// A DOOR CALLS IT with the derivation it saved before the call, when it
/// holds no receipt: after [`RefundError::ProcessAction`], and on a restart
/// with a refund whose outcome it does not know, and with the client key
/// the issue used. It lists every action under the derivation's label,
/// the failed ones too, and answers by their statuses. The label is the
/// derivation's alone, so an action under it whose output 0 pays another
/// key is a refund under the same derivation to another client key: it
/// counts as live.
///
/// It reads the listing until it holds still: a round is four listings
/// (the label alone, beside the reference's failed-actions label, alone
/// again, and beside it again), and counts only when the first and third
/// list the same actions at the same statuses and the second and fourth
/// do; after three rounds that never count,
/// [`PaymentRefundError::ListActions`]. A round can still miss an action
/// whose status changes and changes back between its listings. Each
/// listing reads every page (100 actions a page, by offset, until the
/// server's `totalActions` is reached or a page comes back short); more
/// than 1,000 actions under the label is
/// [`PaymentRefundError::ListActions`], and so is a listing whose paging
/// cannot be trusted: one with a page that repeats an earlier page (each
/// action's txid and status, in order, with a txid among them), one that
/// reads more actions than the server's `totalActions`, or one that comes
/// back short before that count. Actions that carry one txid, in one
/// listing or both, are one refund, at the most advanced status any of
/// them shows (`completed` over `unproven` over `sending` over any other
/// status over `failed`): a txid listed more than once is not by itself a
/// fault, up to a bound. The same full refund issued again is the same
/// transaction: one txid, another action on the storage server. A listing
/// reads up to 199 actions of one txid as one refund; from 200 actions of
/// one txid at one status, once they fill two pages in a row, the second
/// page repeats the first and the listing answers
/// [`PaymentRefundError::ListActions`], as for a storage server that does
/// not page: the two cannot be told apart from the listing. So a door
/// bounds how often it issues one refund again (the door's contract): a
/// handful of attempts, far below 200.
///
/// THE DOOR'S CONTRACT (stated in the README's Refunds section, "The
/// door's contract"): every recovery's answer holds under two conditions.
/// (i) The storage server lists every `failed` action under the
/// reference's failed-actions label and holds a refund it may still send
/// at a status one of the two listings returns, as
/// `bsv-wallet-infra-cloudflare` 0.7.11 and later does. (ii) The caller
/// serializes issue and recovery per refund: it issues again only when no
/// earlier issue of this refund can still be running, holds one claim per
/// refund, and bounds how often it issues one refund again (a handful of
/// attempts, far below 200; after its bound it holds its claim and issues
/// nothing more by itself). On [`recover_refund_by_derivation`]'s `Ok(None)` a door MAY
/// issue again under a NEW derivation ONLY UNDER BOTH CONDITIONS. It is
/// advised to hold the claim and refund from the payment
/// ([`issue_refund_from_payment`] with [`recover_refund`]), where a second
/// issue spends the same output and cannot pay twice: the recovery by
/// derivation is for recovering a receipt.
///
/// Each action under the label is taken (`sending`, `unproven`,
/// `completed`, with a txid, its output 0 paying the client's key),
/// `failed` with a txid (handed to the server, which may still send it,
/// whatever its outputs), not yet decided (`unsigned`, `unprocessed`,
/// `nosend`, `nonfinal`, any other status, a taken one with no txid, one
/// not `failed` whose output 0, or its locking script, the listing leaves
/// out or lists as the empty string, or one whose listed output 0 pays
/// another key), or not counted (`failed` with no txid, whatever its
/// outputs). Every action but a not-counted one is live. The statuses answer:
///
/// - a `completed` refund: its receipt. Two `completed` refunds come only
///   from one derivation used twice: the one whose txid is the smaller as
///   lowercase hex text is answered, whatever the order the server lists
///   them in. A derivation used twice can pay twice, and no recovery
///   undoes it.
/// - otherwise a receipt ONLY WHEN EXACTLY ONE REFUND IS TAKEN AND NOTHING
///   ELSE LIVE STANDS UNDER THE LABEL; anything live beside a taken one:
///   [`PaymentRefundError::RefundStands`] with every txid known (the
///   refunds of this path spend other coins, so both can be mined).
/// - otherwise (none taken), a `failed` refund with a txid or one not yet
///   decided: [`PaymentRefundError::RefundStands`]. A refund the server
///   answered `failed` after it was handed over STANDS FOR GOOD on this
///   path: the door holds its claim, an unpaid refund, never a second
///   payment. The remedy is the refund from the payment
///   ([`issue_refund_from_payment`]), where a second issue spends the same
///   output.
/// - `Ok(None)` only when no action the listings return under the label
///   was ever handed to the server (none listed, or `failed` with no
///   txid). The door's contract (above) decides what a door does on it.
///
/// A receipt recovered from a `sending` or `unproven` refund can still end
/// failed, as `Ok`'s can.
///
/// [`PaymentRefundError::RefundStands`] FOLLOWS A SEND: THE REFUND STANDS
/// ON THE SERVER AND ITS RECEIPT CANNOT BE ASSEMBLED NOW. A DOOR MUST NOT
/// ISSUE ANOTHER REFUND ON IT: it keeps what it owes and calls again
/// later. It is the answer when a `getBeefForTxid` call fails, when the
/// server does not serve the refund or an unproven ancestor of it (while
/// the refund's inputs are unproven, a storage server that serves one
/// transaction a call, as `bsv-wallet-infra-cloudflare` does, usually
/// cannot serve their ancestors), when the transaction served does not
/// match its listing, and for the refunds above. A failed session or
/// `listActions` call is
/// [`PaymentRefundError::ListActions`]. A derivation that is not one
/// [`issue_refund_with_derivation`] takes is
/// [`PaymentRefundError::Refund`] with [`RefundError::KeyDerivation`],
/// before any call.
pub async fn recover_refund_by_derivation(
    server_key: &str,
    client_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    storage_url: Option<&str>,
) -> Result<Option<RefundInfo>, PaymentRefundError> {
    let label = derivation::derivation_label(derivation_prefix, derivation_suffix)
        .map_err(RefundError::KeyDerivation)?;
    let private_key = PrivateKey::from_hex(server_key)
        .map_err(|e| RefundError::KeyDerivation(format!("Invalid server key: {}", e)))?;
    let wallet = ProtoWallet::new(Some(private_key.clone()));
    let server_identity = wallet.identity_key().to_hex();
    let locking_script = refund_locking_script(
        &wallet,
        client_identity_key,
        derivation_prefix,
        derivation_suffix,
    )
    .map_err(|e| RefundError::KeyDerivation(e.0))?;
    let (client, auth) = payment::connect(private_key, &server_identity, storage_url)
        .await
        .map_err(PaymentRefundError::ListActions)?;
    let wanted = Wanted {
        label,
        locking_script: &locking_script,
        spends: None,
        derivation_prefix: derivation_prefix.to_string(),
        derivation_suffix: derivation_suffix.to_string(),
        sender_identity_key: server_identity,
    };
    recover_with(&mut payment::Remote { client, auth }, &wanted).await
}

/// The older path's steps from `createAction` on, paying `locking_script`
/// from the server's own coins: the signed refund's txid and its
/// AtomicBEEF.
async fn refund_from_coins<S: payment::RefundStorage>(
    storage: &mut S,
    wallet: &ProtoWallet,
    locking_script: &str,
    satoshis: u64,
    description: &str,
    labels: &[String],
) -> Result<(String, Vec<u8>), RefundError> {
    let create_args = serde_json::json!({
        "description": description,
        "version": 1, "lockTime": 0,
        "inputs": [], "labels": labels,
        "outputs": [{
            "lockingScript": locking_script,
            "satoshis": satoshis,
            "outputDescription": "BRC-29 refund payment",
            "tags": [],
        }],
        "options": {
            "randomizeOutputs": false,
            "returnTXIDOnly": false,
            "knownTxids": [],
        },
        "isNewTx": true, "isNoSend": false, "isDelayed": false,
        "isSendWith": false, "isRemixChange": false,
        "isSignAction": false, "includeAllSourceTransactions": true,
    });

    let create_result = storage
        .create_action(create_args)
        .await
        .map_err(|refusal| RefundError::CreateAction(refusal.text))?;
    let reference = create_result
        .get("reference")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    // 3. Sign the template
    let signed_tx = signer::sign_create_action_template(wallet, &create_result)
        .map_err(RefundError::Signing)?;
    let txid = signer::compute_txid(&signed_tx);

    // 4. Build the AtomicBEEF before anything is handed over: when it cannot
    //    be built, the action is aborted and nothing is sent.
    let beef_bytes = match payment::atomic_beef(&create_result, signed_tx.clone(), &txid) {
        Ok(bytes) => bytes,
        Err(e) => {
            payment::abort(storage, &reference).await;
            return Err(e);
        }
    };

    // 5. Hand the signed refund to the server via processAction
    let process_args = serde_json::json!({
        "reference": reference,
        "txid": txid,
        "rawTx": signed_tx,
        "sendWith": [],
        "isNewTx": true, "isNoSend": false,
        "isDelayed": false, "isSendWith": false,
    });
    let answer = storage
        .process_action(process_args)
        .await
        .map_err(RefundError::ProcessAction)?;
    if let Some(log) = payment::failed_in_answer(&answer, &txid) {
        return Err(RefundError::ProcessAction(format!(
            "the server answered refund {txid} failed: {log}"
        )));
    }

    // 5b. Relinquish the refund output so the wallet doesn't track it as
    //     spendable — it belongs to the recipient, not us. Best-effort.
    storage.relinquish_output(&format!("{}.0", txid)).await;

    Ok((txid, beef_bytes))
}
