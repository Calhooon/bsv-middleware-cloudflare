//! A refund that spends the payment it refunds.
//!
//! [`issue_refund_from_payment`] asks the storage server for a refund whose
//! one input is the payment's output, named by its outpoint. The refund pays
//! the client; whatever is left after the refund and the fee returns to the
//! server's wallet as change, which the storage server adds to the template
//! itself. [`largest_full_refund`] is the most such a refund can return for a
//! payment, and [`refund_status`] reads, by `listActions`, what the server
//! lists for the refund. Every refund of a payment output pays the client
//! under [`super::refund_derivation`] of that outpoint, and
//! [`recover_refund`] rebuilds the receipt from the payment alone.
//!
//! The refund names the payment's own output as an input, an output the
//! server received as a wallet payment. It needs a storage server that lets
//! such an output be named as an input, as the `bsv-wallet-infra-cloudflare`
//! storage server does. The default server (`storage_url: None`) is not
//! established to. A server that refuses it answers the error of its
//! `createAction`, [`PaymentRefundError::Refund`] with
//! [`RefundError::CreateAction`] and the server's words, with nothing signed.

use super::recover::{recover_with, RecoverStorage, Wanted};
use super::{signer, ChangeOutput, RefundError, RefundInfo, RefundSpend, RefundWithSpend};
use crate::client::WorkerStorageClient;
use bsv_middleware_core::refund::refund_locking_script;
use bsv_sdk::primitives::{to_base64, PrivateKey};
use bsv_sdk::transaction::{Beef, Transaction};
use bsv_sdk::wallet::ProtoWallet;
use serde_json::{json, Value};

/// The fee rate a refund's template is checked against, in satoshis per 1,000
/// bytes: the fee model of a storage server that builds a transaction at this
/// rate and counts a [`REFUND_UNLOCK_BYTES`] unlock, as the
/// `bsv-wallet-infra-cloudflare` storage server does. The default server
/// (`storage_url: None`) is not established to use this fee model. A server
/// whose fee differs answers [`PaymentRefundError::UnexpectedTemplate`], with
/// nothing signed.
pub const REFUND_FEE_RATE_SATS_PER_KB: u64 = 101;

/// The length counted for each input's unlocking script, in bytes, in the fee
/// model of [`REFUND_FEE_RATE_SATS_PER_KB`].
pub const REFUND_UNLOCK_BYTES: u64 = 106;

/// The length of a P2PKH locking script, in bytes.
const P2PKH_LOCK_BYTES: u64 = 25;

/// A `createAction` options member, sent `true` with a refund from a payment:
/// spend the named inputs only. The template is checked to spend the named
/// output alone; any other template is aborted (`UnexpectedTemplate`).
const NAMED_INPUTS_ONLY: &str = "namedInputsOnly";

/// The fee of a refund that spends one payment output, in satoshis: the size
/// the storage server estimates for one input, the refund's output and one
/// change output, at [`REFUND_FEE_RATE_SATS_PER_KB`], rounded up. 23 at
/// 101 satoshis per 1,000 bytes and a 106-byte unlock: the fee of a storage
/// server that uses that fee model (see [`REFUND_FEE_RATE_SATS_PER_KB`]). A
/// server with another fee answers [`PaymentRefundError::UnexpectedTemplate`],
/// with nothing signed.
pub const fn payment_refund_fee() -> u64 {
    // version, input count, output count, lock time
    let fixed = 4 + 1 + 1 + 4;
    // outpoint, unlock length, unlock, sequence
    let input = 32 + 4 + 1 + REFUND_UNLOCK_BYTES + 4;
    // satoshis, script length, script; the refund and the change
    let outputs = 2 * (8 + 1 + P2PKH_LOCK_BYTES);
    let size = fixed + input + outputs;
    (size * REFUND_FEE_RATE_SATS_PER_KB).div_ceil(1000)
}

/// The largest refund [`issue_refund_from_payment`] issues for a payment of
/// `payment_satoshis`: the payment less [`payment_refund_fee`], or 0 when the
/// payment does not cover the fee.
pub const fn largest_full_refund(payment_satoshis: u64) -> u64 {
    payment_satoshis.saturating_sub(payment_refund_fee())
}

/// The payment output a refund spends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentOutpoint {
    /// The payment's transaction id (64 hex characters).
    pub txid: String,
    /// The index of the payment's output in that transaction.
    pub vout: u32,
}

impl PaymentOutpoint {
    /// The outpoint as `<txid>.<vout>`, the txid in lower case.
    pub fn outpoint(&self) -> String {
        format!("{}.{}", self.txid.to_ascii_lowercase(), self.vout)
    }

    /// The label [`issue_refund_from_payment`] gives the refund's action, and
    /// [`refund_status`] lists by: `refund <txid>.<vout>`.
    pub fn refund_label(&self) -> String {
        format!("refund {}", self.outpoint())
    }
}

/// What the storage server lists for a refund's transaction.
///
/// No answer is final: a later read may answer otherwise. A refund is retried
/// only through [`issue_refund_from_payment`], on the same output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RefundStatus {
    /// The server lists the refund as `unproven` (a broadcaster took it) or
    /// `completed` (it is proven).
    Taken,
    /// The server lists the refund as `sending`: no broadcaster has taken it
    /// yet, and the server asks again.
    NotTaken,
    /// The server lists the refund as `failed`. Answered only by a server that
    /// lists failed actions.
    Failed,
    /// The server lists the refund with a status other than these.
    Unknown,
    /// The server lists no action with the refund's txid under its label.
    /// `listActions` may leave out a failed action and an action not yet
    /// processed. This does not mean the refund will not be sent.
    Missing,
}

/// Why [`issue_refund_from_payment`], [`refund_status`], [`recover_refund`]
/// or [`super::recover_refund_by_derivation`] did not answer.
///
/// Every error after the refund is signed carries its `txid`
/// ([`PaymentRefundError::txid`]).
#[derive(Debug)]
#[non_exhaustive]
pub enum PaymentRefundError {
    /// The payment's txid is not 64 hex characters. No call was made.
    InvalidOutpoint(String),
    /// The refund is zero satoshis. No call was made.
    ZeroAmount,
    /// The refund is more than [`largest_full_refund`] of the payment. No call
    /// was made.
    AboveLargest {
        /// The refund asked, in satoshis.
        asked: u64,
        /// The largest refund for this payment, in satoshis.
        largest: u64,
    },
    /// The storage server refused the payment's output as an input: it is
    /// spent, locked by another action, unknown to the server, or not
    /// spendable. Nothing was signed or sent. The output may be held by an
    /// earlier refund of the same payment: read that refund with
    /// [`refund_status`], or rebuild its receipt with [`recover_refund`],
    /// before anything else.
    ///
    /// [`PaymentRefundError::input_unavailable_reason`] gives the server's
    /// reason when it stated one (`data.reason` of its
    /// `ERR_INPUT_UNAVAILABLE` refusal). With
    /// [`InputUnavailableReason::HeldByAction`] the output is held by an
    /// action left unsigned: `bsv-wallet-infra-cloudflare` releases it 30
    /// minutes after that action was last updated (its monitor runs every
    /// 5 minutes), so a door answers "wait", with a `Retry-After` of at least
    /// 35 minutes. Another storage server may release it at another age.
    ///
    /// A door that issued again on [`recover_refund`]'s `Ok(None)` and is
    /// answered this calls [`recover_refund`] first; when that answers
    /// `Ok(None)` again, the reason decides: `HeldByAction`, wait and issue
    /// again; `Spent`, the payment's output is spent by something no
    /// recovery lists as this refund: stop, hold the claim, issue nothing
    /// more; `SourcePending`, issue again later; `Unknown`, `SourceFailed`
    /// or no reason, stop.
    InputUnavailable {
        /// The server's words, for logs only; their form is not stable.
        debug: String,
    },
    /// The server's template is not a refund of the payment alone, paid by
    /// the client (another input, another output, another payer, or other
    /// figures). The action was aborted and nothing was signed or sent; when
    /// it could not be aborted, the text says why.
    UnexpectedTemplate(String),
    /// The refund was signed, but the signed transaction or its AtomicBEEF
    /// did not check. The action was aborted and the transaction was not
    /// handed to the server; when it could not be aborted, `debug` says why.
    NotSent {
        /// The signed refund's txid.
        txid: String,
        /// What did not check, for logs only.
        debug: String,
    },
    /// The `processAction` call that hands the signed refund to the server
    /// failed. The server may hold the refund and send it: read it with
    /// [`refund_status`] and this `txid`, and rebuild its receipt with
    /// [`recover_refund`].
    ProcessAction {
        /// The signed refund's txid.
        txid: String,
        /// The call's error, for logs only.
        debug: String,
    },
    /// The server took the signed refund and answered it `failed`. The
    /// server may still send it later: read it with [`refund_status`] and
    /// this `txid`, and rebuild its receipt with [`recover_refund`], which
    /// answers `None` while the failed refund stands alone (a refund issued
    /// again spends the same output, so at most one is mined).
    SendFailed {
        /// The signed refund's txid.
        txid: String,
        /// The server's log, for logs only; its form is not stable.
        debug: String,
    },
    /// The `listActions` call failed, its answer had no `actions` list, the
    /// label lists more than 1,000 actions, the listing's paging cannot be
    /// trusted (a page of the listing repeats an earlier page, it reads
    /// more actions than the server's `totalActions`, or it comes back
    /// short before that count), the listing did not hold still, or the
    /// server does not serve the failed-actions label. Nothing is known: issue nothing,
    /// call again later.
    ListActions(String),
    /// The storage server refused the refund under `namedInputsOnly`: the
    /// payment's output does not cover the refund and the fee (the output
    /// holds less than `payment_satoshis`, or the server's fee is higher).
    /// THIS ERROR NEVER FOLLOWS A SEND: it is the answer of `createAction`,
    /// before anything is signed, and nothing was sent.
    NamedInputsShort {
        /// The server's words, for logs only; their form is not stable.
        debug: String,
    },
    /// A step of the refund before signing failed as it does for
    /// [`super::issue_refund`].
    Refund(RefundError),
    /// Answered by a recovery ([`recover_refund`],
    /// [`super::recover_refund_by_derivation`]) alone. THE REFUND STANDS ON
    /// THE SERVER: the server lists it as taken, as not yet decided, or as
    /// `failed` after it was handed over (by derivation; from a payment,
    /// only beside a taken one). Its receipt cannot be
    /// assembled now, so the door calls the recovery again later. THIS
    /// ERROR FOLLOWS A SEND: A DOOR MUST NOT ISSUE ANOTHER REFUND ON IT.
    ///
    /// `txids` holds one txid when one refund stands and its transaction,
    /// or an unproven ancestor of it, is not served now (a failed
    /// `getBeefForTxid` call, a transaction the server does not serve).
    /// While the payment is unproven, a storage server that serves one
    /// transaction a call (`bsv-wallet-infra-cloudflare`) usually cannot
    /// serve the payment's own ancestors, so this is the answer until the
    /// payment is mined. It holds one txid when a taken refund's served
    /// transaction does not match its listing. It holds every txid known
    /// when, with none `completed`, a refund is taken and anything else live
    /// stands beside it (another taken one, a `failed` one with a txid, or
    /// one not yet decided): from a payment, which one the chain takes is
    /// not decided, and a call once one is mined answers its receipt; by
    /// derivation, both can be mined. From a payment it holds every txid
    /// known beside two `completed` ones. With none taken it holds the
    /// txids of the refunds not yet decided by the server (`unsigned`,
    /// `unprocessed`, `nosend`, `nonfinal`, or one not `failed` whose
    /// output 0 the listing leaves out or lists with the empty string as
    /// its script), none for an action not yet signed, and, by derivation,
    /// of a `failed` refund that was handed to the server and of one whose
    /// output 0 pays another key.
    RefundStands {
        /// The txids of the refunds that stand; empty when the one standing
        /// has no txid yet.
        txids: Vec<String>,
        /// Why the receipt cannot be assembled now, for logs only.
        debug: String,
    },
}

impl PaymentRefundError {
    /// The signed refund's txid, when the error came after signing; for
    /// [`RefundStands`](Self::RefundStands), when it names one refund.
    pub fn txid(&self) -> Option<&str> {
        match self {
            Self::NotSent { txid, .. }
            | Self::ProcessAction { txid, .. }
            | Self::SendFailed { txid, .. } => Some(txid),
            Self::RefundStands { txids, .. } if txids.len() == 1 => Some(&txids[0]),
            _ => None,
        }
    }
}

impl PaymentRefundError {
    /// The storage server's reason for an
    /// [`InputUnavailable`](Self::InputUnavailable), when it stated one; `None`
    /// for any other error, and for a server that answers its refusal in
    /// words alone.
    pub fn input_unavailable_reason(&self) -> Option<InputUnavailableReason> {
        let Self::InputUnavailable { debug } = self else {
            return None;
        };
        let (_, marked) = debug.rsplit_once(REASON_MARK)?;
        InputUnavailableReason::of_word(marked.strip_suffix(']')?)
    }
}

/// Why the storage server refused the payment's output as an input: the
/// `data.reason` of its `ERR_INPUT_UNAVAILABLE` refusal, as
/// `bsv-wallet-infra-cloudflare` states it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InputUnavailableReason {
    /// `heldByAction`: held by an action not yet signed. The server
    /// releases it when it fails that action (see
    /// [`PaymentRefundError::InputUnavailable`]); a door answers "wait".
    HeldByAction,
    /// `spent`: spent by an action past signing, or marked spent.
    Spent,
    /// `unknown`: the server holds no such output for this wallet.
    Unknown,
    /// `sourceFailed`: the payment's transaction failed or was refused.
    SourceFailed,
    /// `sourcePending`: the payment's transaction is not yet completed: it
    /// waits on its send, its proof or its broadcast request, or is not yet
    /// signed.
    SourcePending,
}

impl InputUnavailableReason {
    /// The server's word for the reason.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HeldByAction => "heldByAction",
            Self::Spent => "spent",
            Self::Unknown => "unknown",
            Self::SourceFailed => "sourceFailed",
            Self::SourcePending => "sourcePending",
        }
    }

    /// The reason the server's word names.
    fn of_word(word: &str) -> Option<Self> {
        [
            Self::HeldByAction,
            Self::Spent,
            Self::Unknown,
            Self::SourceFailed,
            Self::SourcePending,
        ]
        .into_iter()
        .find(|r| r.as_str() == word)
    }
}

impl std::fmt::Display for PaymentRefundError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidOutpoint(txid) => write!(f, "invalid payment txid: {txid:?}"),
            Self::ZeroAmount => f.write_str("a refund of zero satoshis"),
            Self::AboveLargest { asked, largest } => write!(
                f,
                "refund of {asked} satoshis is above the largest for this payment, {largest}"
            ),
            Self::InputUnavailable { .. } => f.write_str("the payment output is unavailable"),
            Self::UnexpectedTemplate(msg) => write!(f, "unexpected createAction template: {msg}"),
            Self::NotSent { txid, debug } => write!(f, "refund {txid} not sent: {debug}"),
            Self::ProcessAction { txid, debug } => {
                write!(f, "processAction of refund {txid}: {debug}")
            }
            Self::SendFailed { txid, .. } => write!(f, "the server answered refund {txid} failed"),
            Self::ListActions(msg) => write!(f, "listActions: {msg}"),
            Self::NamedInputsShort { .. } => {
                f.write_str("the payment output does not cover the refund and the fee")
            }
            Self::Refund(e) => e.fmt(f),
            Self::RefundStands { txids, debug } if txids.is_empty() => {
                write!(
                    f,
                    "a refund stands; no receipt can be assembled now: {debug}"
                )
            }
            Self::RefundStands { txids, debug } => write!(
                f,
                "refund {} stands; its receipt cannot be assembled now: {debug}",
                txids.join(", ")
            ),
        }
    }
}

impl std::error::Error for PaymentRefundError {}

impl From<RefundError> for PaymentRefundError {
    fn from(e: RefundError) -> Self {
        Self::Refund(e)
    }
}

/// Refund `satoshis` to the client from the payment output `payment` of
/// `payment_satoshis`, spending that output and no other.
///
/// The arguments after `payment_satoshis` are [`super::issue_refund`]'s;
/// `originator` is not used: the refund's derivation is no nonce. The
/// refund's transaction has one input, the payment output, signed with the
/// key derived from the derivation data the server returns for it, and pays
/// the client at output 0; when the refund is less than
/// [`largest_full_refund`], the rest returns to the server's wallet as change.
/// The action is labelled [`PaymentOutpoint::refund_label`].
///
/// Every refund it makes, full or partial, pays the client's BRC-29 key
/// under [`super::refund_derivation`] of `payment`: the derivation prefix and
/// suffix are computed from the outpoint by a stated rule, the same for
/// every refund of that output, and the receipt can be rebuilt from the
/// payment alone ([`super::recover_refund`]).
///
/// Before any call: a txid that is not 64 hex characters, a refund of 0, or a
/// refund above [`largest_full_refund`] of `payment_satoshis` is an error.
/// A server that refuses the output answers
/// [`PaymentRefundError::InputUnavailable`], with its reason where it states
/// one ([`PaymentRefundError::input_unavailable_reason`]); a server whose
/// output does not cover the refund and the fee answers
/// [`PaymentRefundError::NamedInputsShort`]. A template with any other input
/// or output, whose input is not `payment_satoshis`, whose input was not paid
/// by `client_identity_key`, or whose fee is not [`payment_refund_fee`], is
/// aborted and answers [`PaymentRefundError::UnexpectedTemplate`].
///
/// The fee is [`payment_refund_fee`], 23 satoshis: the fee model of a storage
/// server that builds at [`REFUND_FEE_RATE_SATS_PER_KB`] and counts a
/// [`REFUND_UNLOCK_BYTES`] unlock, as the `bsv-wallet-infra-cloudflare`
/// storage server does. The default server (`storage_url: None`) is not
/// established to use this fee model. A server whose fee differs answers
/// [`PaymentRefundError::UnexpectedTemplate`], with nothing signed.
///
/// The refund names the payment's own output as an input, an output the
/// server received as a wallet payment. It needs a storage server that lets
/// such an output be named as an input, as the `bsv-wallet-infra-cloudflare`
/// storage server does. The default server (`storage_url: None`) is not
/// established to. A server that refuses it answers the error of its
/// `createAction`, [`PaymentRefundError::Refund`] with
/// [`RefundError::CreateAction`] and the server's words, with nothing signed.
///
/// Once the refund is signed, every error carries its txid
/// ([`PaymentRefundError::txid`]). The AtomicBEEF is built before the refund
/// is handed to the server; when it cannot be, the action is aborted
/// ([`PaymentRefundError::NotSent`]). An abort that fails is told in the
/// error's text. A failed `processAction` call is
/// [`PaymentRefundError::ProcessAction`], and a `failed` answer for the
/// refund is [`PaymentRefundError::SendFailed`].
///
/// `Ok` means the calls were made and the signed refund was handed to the
/// server. It does not say what became of it: read that with
/// [`refund_status`] and the returned `txid`, and that answer is not final
/// either. A door that holds no receipt (after
/// [`PaymentRefundError::ProcessAction`] or
/// [`PaymentRefundError::SendFailed`], or after a restart) rebuilds it with
/// [`recover_refund`].
///
/// A refund is retried only through this function, on the same output, never
/// from other coins, under the door's contract ([`recover_refund`]; the
/// README's Refunds section): the caller issues again only when no earlier
/// issue of this refund can still be running, and holds one claim per
/// refund.
#[allow(clippy::too_many_arguments)]
pub async fn issue_refund_from_payment(
    server_key: &str,
    client_identity_key: &str,
    payment: &PaymentOutpoint,
    payment_satoshis: u64,
    satoshis: u64,
    description: &str,
    originator: &str,
    storage_url: Option<&str>,
) -> Result<RefundInfo, PaymentRefundError> {
    issue_refund_from_payment_with_spend(
        server_key,
        client_identity_key,
        payment,
        payment_satoshis,
        satoshis,
        description,
        originator,
        storage_url,
    )
    .await
    .map(|issued| issued.refund)
}

/// [`issue_refund_from_payment`], its answer naming what the refund spent
/// beside it ([`RefundWithSpend::spend`]): the fee, and the change that
/// returned to the server's wallet, with the derivation that spends it
/// ([`RefundSpend::change_outputs`]). The arguments, the rules and the
/// errors are that call's.
#[allow(clippy::too_many_arguments)]
pub async fn issue_refund_from_payment_with_spend(
    server_key: &str,
    client_identity_key: &str,
    payment: &PaymentOutpoint,
    payment_satoshis: u64,
    satoshis: u64,
    description: &str,
    originator: &str,
    storage_url: Option<&str>,
) -> Result<RefundWithSpend, PaymentRefundError> {
    check_request(payment, payment_satoshis, satoshis)?;
    // The refund's derivation is the rule's, not a nonce of this originator.
    let _ = originator;

    let private_key = PrivateKey::from_hex(server_key)
        .map_err(|e| RefundError::KeyDerivation(format!("Invalid server key: {}", e)))?;
    let wallet = ProtoWallet::new(Some(private_key.clone()));
    let server_identity = wallet.identity_key().to_hex();

    let (refund_prefix, refund_suffix, locking_script) =
        payment_refund_key(&wallet, client_identity_key, payment)?;

    let (client, auth) = connect(private_key, &server_identity, storage_url)
        .await
        .map_err(RefundError::CreateAction)?;
    let mut storage = Remote { client, auth };

    let refund = Refund {
        client_identity_key,
        payment,
        payment_satoshis,
        satoshis,
        locking_script: &locking_script,
    };
    let sent = refund_with(&mut storage, &wallet, &refund, description).await?;
    Ok(RefundWithSpend {
        refund: receipt(
            refund_prefix,
            refund_suffix,
            server_identity,
            satoshis,
            sent.txid,
            &sent.beef,
        ),
        spend: sent.spend,
    })
}

/// The receipt of a refund handed to the server.
fn receipt(
    derivation_prefix: String,
    derivation_suffix: String,
    sender_identity_key: String,
    satoshis: u64,
    txid: String,
    beef_bytes: &[u8],
) -> RefundInfo {
    RefundInfo {
        transaction: to_base64(beef_bytes),
        derivation_prefix,
        derivation_suffix,
        sender_identity_key,
        satoshis,
        txid,
    }
}

/// What the storage server lists for the refund `refund_txid` of `payment`,
/// read from its `listActions` under the refund's label.
///
/// The answer is the [`RefundStatus`] of the action whose txid is
/// `refund_txid` (of several actions with that txid, the most advanced
/// status any of them shows: `completed` or `unproven` over `sending` over
/// any other status over `failed`); [`RefundStatus::Missing`] when there
/// is none. No answer is final.
///
/// Each call makes calls to the storage server (`makeAvailable`,
/// `findOrInsertUser`, and one `listActions` a page of 100 actions, every
/// page read), and answers [`PaymentRefundError::ListActions`] when a call
/// fails, when more than 1,000 actions are under the label, or when the
/// listing's paging cannot be trusted (a page of the listing repeats an
/// earlier page, it reads more actions than the server's `totalActions`,
/// or it comes back short before that count). The server reads through the
/// wallet's live actions to answer `listActions`, so a call costs in
/// proportion to the wallet's history. Read it when a refund's state is
/// needed, not on a schedule.
pub async fn refund_status(
    server_key: &str,
    payment: &PaymentOutpoint,
    refund_txid: &str,
    storage_url: Option<&str>,
) -> Result<RefundStatus, PaymentRefundError> {
    let private_key = PrivateKey::from_hex(server_key)
        .map_err(|e| RefundError::KeyDerivation(format!("Invalid server key: {}", e)))?;
    let server_identity = ProtoWallet::new(Some(private_key.clone()))
        .identity_key()
        .to_hex();
    let (client, auth) = connect(private_key, &server_identity, storage_url)
        .await
        .map_err(PaymentRefundError::ListActions)?;
    status_with(&mut Remote { client, auth }, payment, refund_txid).await
}

/// The [`RefundStatus`] of the action `refund_txid` under the refund label
/// of `payment`, as `storage` lists it.
async fn status_with<S: RecoverStorage>(
    storage: &mut S,
    payment: &PaymentOutpoint,
    refund_txid: &str,
) -> Result<RefundStatus, PaymentRefundError> {
    let actions = super::recover::list(storage, &list_actions_args(payment)).await?;
    status_from_list(&json!({ "actions": actions }), refund_txid)
}

/// The derivation prefix and suffix of a refund of `payment`, and the
/// locking script of the client's key under them.
fn payment_refund_key(
    wallet: &ProtoWallet,
    client_identity_key: &str,
    payment: &PaymentOutpoint,
) -> Result<(String, String, String), RefundError> {
    let (refund_prefix, refund_suffix) = super::refund_derivation(payment);
    let locking_script =
        refund_locking_script(wallet, client_identity_key, &refund_prefix, &refund_suffix)
            .map_err(|e| RefundError::KeyDerivation(e.0))?;
    Ok((refund_prefix, refund_suffix, locking_script))
}

/// The receipt of the refund of `payment`, rebuilt from what the storage
/// server holds: the same refund [`issue_refund_from_payment`] returns on
/// `Ok` (txid, derivation, amount, sender). Its AtomicBEEF may differ from
/// `Ok`'s bytes: once the refund is mined it carries the refund's own
/// proof.
///
/// A DOOR CALLS IT when it holds no receipt for a refund it asked for:
/// after [`PaymentRefundError::ProcessAction`], after
/// [`PaymentRefundError::SendFailed`], and on a restart with a refund whose
/// outcome it does not know. The arguments are [`refund_status`]'s, with
/// the client's identity key in place of the refund's txid: the derivation
/// is [`super::refund_derivation`] of `payment`, so nothing else is needed.
///
/// THE DOOR'S CONTRACT (stated in the README's Refunds section, "The
/// door's contract"): every answer below holds under two conditions. (i)
/// The storage server lists every `failed` action under the reference's
/// failed-actions label and holds a refund it may still send at a status
/// one of the two listings returns, as `bsv-wallet-infra-cloudflare`
/// 0.7.11 and later does; `bsv-wallet-infra-cloudflare` 0.7.10 and earlier
/// answer that label with their ordinary listing, and the reference's
/// storage holds a failed action its wallet's owner asks to unfail
/// (`listFailedActions` with `unfail`) at the status `unfail`, which
/// neither listing returns. (ii) The caller serializes issue and recovery
/// per refund: it issues again only when no earlier issue of this refund
/// can still be running, holds one claim per refund, and bounds how often
/// it issues one refund again (a handful of attempts, far below 200; after
/// its bound it holds its claim and issues nothing more by itself).
///
/// It lists every action labelled [`PaymentOutpoint::refund_label`], the
/// failed ones too (`listActions`, outputs and their locking scripts
/// included), and keeps those whose output 0 pays the client's key under
/// the rule's derivation, or is not listed (or lists the empty string as
/// its script), and whose transaction, when
/// its bytes can be read by `getBeefForTxid`, spends `payment`. A taken
/// refund must be served, with its txid the listed one and its output 0
/// the listed output.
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
/// back short before that count. An action the failed-actions listing
/// returns at a status other than `failed` is
/// [`PaymentRefundError::ListActions`]: the server does not serve that
/// label.
///
/// Actions that carry one txid, in one listing or both, are one refund,
/// at the most advanced status any of them shows (`completed` over
/// `unproven` over `sending` over any other status over `failed`): a txid
/// listed more than once is not by itself a fault, up to a bound. The same
/// full refund issued again is the same transaction: one txid, another
/// action on the storage server. A listing reads up to 199 actions of one
/// txid as one refund; from 200 actions of one txid at one status, once
/// they fill two pages in a row, the second page repeats the first and the
/// listing answers [`PaymentRefundError::ListActions`], as for a storage
/// server that does not page: the two cannot be told apart from the
/// listing. So a door bounds how often it issues one refund again (the
/// door's contract): a handful of attempts, far below 200.
///
/// An action under the label whose listed output 0 pays another key is
/// not this refund and is NOT COUNTED AT ANY STATUS: a refund issued again
/// spends the same output, so at most one of them is mined.
///
/// Each action kept is taken (`sending`, `unproven`, `completed`, with a
/// txid), `failed` with a txid (whatever else it lists), not yet decided
/// (`unsigned`, `unprocessed`, `nosend`, `nonfinal`, any other status, a
/// taken one with no txid, or one not `failed` whose output 0, or its
/// locking script, the listing leaves out or lists as the empty string),
/// or not counted (`failed` with no txid, whatever its
/// outputs). Every action but a not-counted one is live. It answers:
///
/// - a `completed` refund: its receipt (two `completed` ones:
///   [`PaymentRefundError::RefundStands`]).
/// - otherwise a receipt ONLY WHEN EXACTLY ONE REFUND IS TAKEN AND NOTHING
///   ELSE LIVE STANDS UNDER THE LABEL; anything live beside a taken one:
///   [`PaymentRefundError::RefundStands`] with every txid known: they
///   spend one output, so at most one is mined, and which one the chain
///   takes is not decided; call again when one is mined.
/// - otherwise (none taken), one not yet decided:
///   [`PaymentRefundError::RefundStands`].
/// - otherwise `Ok(None)`: none taken and none undecided, perhaps `failed`
///   refunds, however many, with a txid or without, up to the listing's
///   bound (199 actions of one txid; from 200 at one status,
///   [`PaymentRefundError::ListActions`]). A refund issued again
///   spends the same output as any refund the server sends after all, so
///   at most one is mined: issuing again cannot pay twice. A failed one may
///   still come back and be the one mined: after issuing again, the door
///   calls `recover_refund` again later, and when it answers a receipt
///   whose txid differs from the one the door handed over, the door hands
///   over that receipt. An issue again answered
///   [`PaymentRefundError::InputUnavailable`] ends by its reason
///   ([`PaymentRefundError::input_unavailable_reason`]).
///
/// It then reads each unproven ancestor of the answered refund the same
/// way, until a proven one, and returns the transaction as AtomicBEEF. No
/// answer is final: a refund the server sends after all is found by a
/// later call, and a receipt recovered from a `sending` or `unproven`
/// refund can still end failed, as `Ok`'s can.
///
/// [`PaymentRefundError::RefundStands`] FOLLOWS A SEND: THE REFUND STANDS
/// ON THE SERVER AND ITS RECEIPT CANNOT BE ASSEMBLED NOW. A DOOR MUST NOT
/// ISSUE ANOTHER REFUND ON IT: it keeps what it owes and calls again
/// later. It is the answer when a `getBeefForTxid` call fails, when the
/// server does not serve the refund or an unproven ancestor of it, when
/// the transaction served does not match its listing, and for the refunds
/// above. While the payment is unproven, a
/// storage server that serves one transaction a call
/// (`bsv-wallet-infra-cloudflare`) usually cannot serve the payment's own
/// ancestors, so the answer is [`PaymentRefundError::RefundStands`] until
/// the payment is mined: the usual case for a refund made soon after its
/// payment.
///
/// A txid that is not 64 hex characters is
/// [`PaymentRefundError::InvalidOutpoint`], before any call. A failed
/// session or `listActions` call is [`PaymentRefundError::ListActions`].
/// No recovery answers [`RefundError::BeefConstruction`].
///
/// ```no_run
/// use bsv_middleware_cloudflare::refund::{
///     issue_refund_from_payment, recover_refund, PaymentOutpoint, PaymentRefundError,
///     RefundInfo,
/// };
///
/// async fn refund(
///     key: &str,
///     client: &str,
///     payment: &PaymentOutpoint,
///     paid: u64,
///     url: &str,
/// ) -> Result<Option<RefundInfo>, PaymentRefundError> {
///     match issue_refund_from_payment(key, client, payment, paid, paid - 23, "refund", "door", Some(url)).await {
///         Ok(receipt) => Ok(Some(receipt)),
///         // The server may hold the refund: rebuild its receipt. On
///         // `RefundStands` the refund stands: keep the claim, call again
///         // later, never issue another.
///         Err(PaymentRefundError::ProcessAction { .. } | PaymentRefundError::SendFailed { .. }) => {
///             recover_refund(key, client, payment, Some(url)).await
///         }
///         Err(e) => Err(e),
///     }
/// }
/// ```
pub async fn recover_refund(
    server_key: &str,
    client_identity_key: &str,
    payment: &PaymentOutpoint,
    storage_url: Option<&str>,
) -> Result<Option<RefundInfo>, PaymentRefundError> {
    check_outpoint(payment)?;
    let private_key = PrivateKey::from_hex(server_key)
        .map_err(|e| RefundError::KeyDerivation(format!("Invalid server key: {}", e)))?;
    let wallet = ProtoWallet::new(Some(private_key.clone()));
    let server_identity = wallet.identity_key().to_hex();
    let (derivation_prefix, derivation_suffix, locking_script) =
        payment_refund_key(&wallet, client_identity_key, payment)?;
    let (client, auth) = connect(private_key, &server_identity, storage_url)
        .await
        .map_err(PaymentRefundError::ListActions)?;
    let wanted = Wanted {
        label: payment.refund_label(),
        locking_script: &locking_script,
        spends: Some(payment),
        derivation_prefix,
        derivation_suffix,
        sender_identity_key: server_identity,
    };
    recover_with(&mut Remote { client, auth }, &wanted).await
}

/// The figures of one refund from a payment.
struct Refund<'a> {
    client_identity_key: &'a str,
    payment: &'a PaymentOutpoint,
    payment_satoshis: u64,
    satoshis: u64,
    locking_script: &'a str,
}

/// The storage calls a refund makes, after the session.
pub(super) trait RefundStorage {
    async fn create_action(&mut self, args: Value) -> Result<Value, Refusal>;
    async fn abort_action(&mut self, reference: &str);
    /// [`abort_action`](Self::abort_action), its failure told.
    async fn try_abort_action(&mut self, reference: &str) -> Result<(), String> {
        self.abort_action(reference).await;
        Ok(())
    }
    async fn process_action(&mut self, args: Value) -> Result<Value, String>;
    async fn relinquish_output(&mut self, output: &str);
}

/// A failed `createAction`: the error's words, and the `data` of the
/// server's JSON-RPC error when it answered one.
#[derive(Debug, Clone)]
pub(super) struct Refusal {
    pub(super) text: String,
    pub(super) data: Option<Value>,
    /// Whether the failure is that the reply is not the server's verified
    /// answer.
    pub(super) unverified: bool,
}

impl Refusal {
    /// The error's words. A reply that does not verify names no action the
    /// client can trust: nothing is signed, no abort is sent, and the words
    /// say so.
    pub(super) fn told(&self) -> String {
        if self.unverified {
            return format!("{}{NO_ABORT}", self.text);
        }
        self.text.clone()
    }
}

/// What a `createAction` failure's words end with when the reply did not
/// verify.
const NO_ABORT: &str = "; nothing was signed and no abort was sent: coins the server \
                                   holds for it stay held until the server releases them";

/// The storage server, through a client with a session.
pub(super) struct Remote {
    pub(super) client: WorkerStorageClient,
    pub(super) auth: Value,
}

impl RefundStorage for Remote {
    async fn create_action(&mut self, args: Value) -> Result<Value, Refusal> {
        self.client
            .rpc_call_verified("createAction", vec![self.auth.clone(), args])
            .await
            .map_err(|f| Refusal {
                text: f.error.to_string(),
                data: f.data,
                unverified: f.unverified,
            })
    }

    /// Best effort: release the inputs of an action that will not be sent.
    async fn abort_action(&mut self, reference: &str) {
        let _ = self.try_abort_action(reference).await;
    }

    async fn try_abort_action(&mut self, reference: &str) -> Result<(), String> {
        let answer: Value = self
            .client
            .rpc_call_verified(
                "abortAction",
                vec![self.auth.clone(), json!({ "reference": reference })],
            )
            .await
            .map_err(|f| f.error.to_string())?;
        match answer.get("aborted").and_then(Value::as_bool) {
            Some(false) => Err("the server answered that it did not abort it".into()),
            _ => Ok(()),
        }
    }

    async fn process_action(&mut self, args: Value) -> Result<Value, String> {
        self.client
            .rpc_call_verified("processAction", vec![self.auth.clone(), args])
            .await
            .map_err(|f| f.error.to_string())
    }

    /// Best effort, as `issue_refund`: the refund's output is the client's.
    async fn relinquish_output(&mut self, output: &str) {
        let args = json!({ "basket": "default", "output": output });
        let _ = self.client.relinquish_output(self.auth.clone(), args).await;
    }
}

impl RecoverStorage for Remote {
    async fn list_actions(&mut self, args: Value) -> Result<Value, String> {
        self.client
            .rpc_call_verified("listActions", vec![self.auth.clone(), args])
            .await
            .map_err(|f| f.error.to_string())
    }

    async fn get_beef_for_txid(&mut self, txid: &str) -> Result<Value, String> {
        self.client
            .rpc_call_verified(
                "getBeefForTxid",
                vec![self.auth.clone(), json!({ "txid": txid })],
            )
            .await
            .map_err(|f| f.error.to_string())
    }
}

/// The refund's steps from `createAction` on: the refund handed over.
async fn refund_with<S: RefundStorage>(
    storage: &mut S,
    wallet: &ProtoWallet,
    refund: &Refund<'_>,
    description: &str,
) -> Result<super::Sent, PaymentRefundError> {
    let payment = refund.payment;
    let args = create_args(refund.locking_script, refund.satoshis, description, payment);
    let template = match storage.create_action(args).await {
        Ok(template) => template,
        Err(refusal) if refusal.unverified => {
            return Err(RefundError::CreateAction(refusal.told()).into());
        }
        Err(refusal) => return Err(classify_create_error(payment, &refusal)),
    };
    let reference = template
        .get("reference")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    if let Err(msg) = check_template(&template, refund) {
        let msg = aborted(storage, &reference, msg).await;
        return Err(PaymentRefundError::UnexpectedTemplate(msg));
    }

    let signed_tx = match signer::sign_create_action_template(wallet, &template) {
        Ok(tx) => tx,
        Err(e) => {
            let e = aborted(storage, &reference, e).await;
            return Err(RefundError::Signing(e).into());
        }
    };
    let txid = signer::compute_txid(&signed_tx);

    let beef = check_signed(&signed_tx, refund)
        .and_then(|()| atomic_beef(&template, signed_tx.clone(), &txid).map_err(|e| e.to_string()));
    let beef_bytes = match beef {
        Ok(bytes) => bytes,
        Err(debug) => {
            let debug = aborted(storage, &reference, debug).await;
            return Err(PaymentRefundError::NotSent { txid, debug });
        }
    };

    let process_args = json!({
        "reference": reference,
        "txid": txid,
        "rawTx": signed_tx,
        "sendWith": [],
        "isNewTx": true, "isNoSend": false,
        "isDelayed": false, "isSendWith": false,
    });
    let answer = match storage.process_action(process_args).await {
        Ok(answer) => answer,
        Err(debug) => return Err(PaymentRefundError::ProcessAction { txid, debug }),
    };
    if let Some(debug) = failed_in_answer(&answer, &txid) {
        return Err(PaymentRefundError::SendFailed { txid, debug });
    }

    storage.relinquish_output(&format!("{}.0", txid)).await;
    Ok(super::Sent {
        txid,
        beef: beef_bytes,
        spend: spend_of(&template),
    })
}

/// What a refund of a template [`check_template`] passed spends beside the
/// refund: [`payment_refund_fee`], and the server's change at output 1 when
/// there is one.
fn spend_of(template: &Value) -> RefundSpend {
    let text = |value: &Value, name: &str| {
        let member = value.get(name).and_then(Value::as_str);
        member.unwrap_or("").to_string()
    };
    let change_outputs: Vec<ChangeOutput> = template
        .pointer("/outputs/1")
        .map(|change| ChangeOutput {
            vout: 1,
            satoshis: change.get("satoshis").and_then(Value::as_u64).unwrap_or(0),
            derivation_prefix: text(template, "derivationPrefix"),
            derivation_suffix: text(change, "derivationSuffix"),
        })
        .into_iter()
        .collect();
    RefundSpend {
        fee: payment_refund_fee(),
        charge: None,
        change: change_outputs.iter().map(|c| c.satoshis).sum(),
        change_outputs,
    }
}

/// A storage client with a session, and the `auth` member of its calls. The
/// answers it reads are the server's verified ones, as the refund's are.
pub(super) async fn connect(
    private_key: PrivateKey,
    server_identity: &str,
    storage_url: Option<&str>,
) -> Result<(WorkerStorageClient, Value), String> {
    let storage_wallet = ProtoWallet::new(Some(private_key));
    let mut client = match storage_url {
        Some(url) => WorkerStorageClient::new(storage_wallet, url),
        None => WorkerStorageClient::mainnet(storage_wallet),
    };
    let _: Value = client
        .rpc_call_verified("makeAvailable", vec![])
        .await
        .map_err(|f| f.error.to_string())?;
    let user: Value = client
        .rpc_call_verified("findOrInsertUser", vec![json!(server_identity)])
        .await
        .map_err(|f| f.error.to_string())?;
    let user_id = user.get("userId").and_then(|v| v.as_i64());
    Ok((
        client,
        json!({ "identityKey": server_identity, "userId": user_id }),
    ))
}

/// Releases the inputs of an action that will not be sent, and answers
/// `text`, with why the action was not aborted when it was not.
async fn aborted<S: RefundStorage>(storage: &mut S, reference: &str, text: String) -> String {
    let abort_error = abort_or_why(storage, reference).await;
    super::built::with_abort_error(text, abort_error.as_deref())
}

/// Releases the inputs of an action that will not be sent, and answers why
/// it was not aborted when it was not.
pub(super) async fn abort_or_why<S: RefundStorage>(
    storage: &mut S,
    reference: &str,
) -> Option<String> {
    if reference.is_empty() {
        return Some("the server named no reference for it".into());
    }
    let failed = storage.try_abort_action(reference).await.err()?;
    Some(super::built::bounded(&failed))
}

/// The checks made before any call.
fn check_request(
    payment: &PaymentOutpoint,
    payment_satoshis: u64,
    satoshis: u64,
) -> Result<(), PaymentRefundError> {
    check_outpoint(payment)?;
    if satoshis == 0 {
        return Err(PaymentRefundError::ZeroAmount);
    }
    let largest = largest_full_refund(payment_satoshis);
    if satoshis > largest {
        return Err(PaymentRefundError::AboveLargest {
            asked: satoshis,
            largest,
        });
    }
    Ok(())
}

/// The payment's txid is 64 hex characters.
fn check_outpoint(payment: &PaymentOutpoint) -> Result<(), PaymentRefundError> {
    if payment.txid.len() != 64 || !payment.txid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PaymentRefundError::InvalidOutpoint(payment.txid.clone()));
    }
    Ok(())
}

/// The `createAction` arguments: [`super::issue_refund`]'s, with the payment
/// output as the one input, the refund's label and [`NAMED_INPUTS_ONLY`].
fn create_args(
    locking_script: &str,
    satoshis: u64,
    description: &str,
    payment: &PaymentOutpoint,
) -> Value {
    json!({
        "description": description,
        "version": 1, "lockTime": 0,
        "inputs": [{
            "outpoint": payment.outpoint(),
            "inputDescription": "payment refunded",
        }],
        "labels": [payment.refund_label()],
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
            NAMED_INPUTS_ONLY: true,
        },
        "isNewTx": true, "isNoSend": false, "isDelayed": false,
        "isSendWith": false, "isRemixChange": false,
        "isSignAction": false, "includeAllSourceTransactions": true,
    })
}

/// The `data.code` of a storage server's refusal of a named input.
const INPUT_UNAVAILABLE_CODE: &str = "ERR_INPUT_UNAVAILABLE";

/// What [`PaymentRefundError::InputUnavailable`]'s `debug` ends with when the
/// server stated its reason: `[reason: <word>]`.
const REASON_MARK: &str = " [reason: ";

/// A failed `createAction`, classified by the server's `data` first (its
/// `ERR_INPUT_UNAVAILABLE` refusal of the payment's output, with its
/// reason), then by its words, as an older server answers: the refusal of
/// the named output is [`PaymentRefundError::InputUnavailable`], the
/// refusal of named inputs that do not cover the outputs
/// [`PaymentRefundError::NamedInputsShort`], anything else
/// [`RefundError::CreateAction`].
fn classify_create_error(payment: &PaymentOutpoint, refusal: &Refusal) -> PaymentRefundError {
    let text = refusal.text.as_str();
    let data = refusal.data.as_ref();
    let member = |name: &str| data.and_then(|d| d.get(name)).and_then(Value::as_str);
    let this_output =
        member("outpoint").is_none_or(|o| o.eq_ignore_ascii_case(&payment.outpoint()));
    // The mark is written here alone: the server's words never carry it,
    // rewritten until none is left.
    let mut unmarked = text.to_string();
    while unmarked.contains(REASON_MARK) {
        unmarked = unmarked.replace(REASON_MARK, " [reason ");
    }
    if member("code") == Some(INPUT_UNAVAILABLE_CODE) && this_output {
        let debug = match member("reason") {
            Some(word) => match InputUnavailableReason::of_word(word) {
                Some(reason) => format!("{unmarked}{REASON_MARK}{}]", reason.as_str()),
                None => format!("{unmarked} (reason {word:?})"),
            },
            None => unmarked,
        };
        return PaymentRefundError::InputUnavailable { debug };
    }
    let lower = text.to_ascii_lowercase();
    let needle = format!("explicit input {} is unavailable", payment.outpoint());
    if lower.contains(&needle) {
        PaymentRefundError::InputUnavailable { debug: unmarked }
    } else if lower.contains("the named inputs (")
        && lower.contains("do not cover the outputs")
        && lower.contains("namedinputsonly")
    {
        PaymentRefundError::NamedInputsShort {
            debug: text.to_string(),
        }
    } else {
        PaymentRefundError::Refund(RefundError::CreateAction(text.to_string()))
    }
}

/// The template spends the payment alone, at its satoshis and paid by the
/// client, pays the refund at output 0, has at most one more output, the
/// server's change, and leaves exactly [`payment_refund_fee`] as fee.
fn check_template(template: &Value, refund: &Refund<'_>) -> Result<(), String> {
    let payment = refund.payment;
    let inputs = template
        .get("inputs")
        .and_then(|v| v.as_array())
        .ok_or("no inputs")?;
    if inputs.len() != 1 {
        return Err(format!("{} inputs, not 1", inputs.len()));
    }
    let input = &inputs[0];
    let txid = input.get("sourceTxid").and_then(|v| v.as_str());
    let vout = input.get("sourceVout").and_then(|v| v.as_u64());
    if !txid.is_some_and(|t| t.eq_ignore_ascii_case(&payment.txid))
        || vout != Some(u64::from(payment.vout))
    {
        return Err("the input is not the payment output".into());
    }
    let source = input.get("sourceSatoshis").and_then(|v| v.as_u64());
    if source != Some(refund.payment_satoshis) {
        return Err(format!(
            "the input is {source:?} satoshis, not {}",
            refund.payment_satoshis
        ));
    }
    let payer = input.get("senderIdentityKey").and_then(|v| v.as_str());
    if !payer.is_some_and(|k| k.eq_ignore_ascii_case(refund.client_identity_key)) {
        return Err("the input was not paid by the client".into());
    }

    let outputs = template
        .get("outputs")
        .and_then(|v| v.as_array())
        .ok_or("no outputs")?;
    let first = outputs.first().ok_or("no outputs")?;
    let first_script = first.get("lockingScript").and_then(|v| v.as_str());
    let first_sats = first.get("satoshis").and_then(|v| v.as_u64());
    if !first_script.is_some_and(|s| s.eq_ignore_ascii_case(refund.locking_script))
        || first_sats != Some(refund.satoshis)
    {
        return Err("output 0 is not the refund".into());
    }
    let change = match outputs.get(1..).unwrap_or_default() {
        [] => 0,
        [change] => {
            let script = change
                .get("lockingScript")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let suffix = change.get("derivationSuffix").and_then(|v| v.as_str());
            if !script.is_empty() || suffix.is_none_or(str::is_empty) {
                return Err("output 1 is not the server's change".into());
            }
            change
                .get("satoshis")
                .and_then(|v| v.as_u64())
                .ok_or("output 1 has no satoshis")?
        }
        more => return Err(format!("{} outputs, not 1 or 2", more.len() + 1)),
    };
    let fee = refund
        .payment_satoshis
        .checked_sub(refund.satoshis)
        .and_then(|rest| rest.checked_sub(change));
    if fee != Some(payment_refund_fee()) {
        return Err(format!(
            "the fee is {fee:?} satoshis, not {}",
            payment_refund_fee()
        ));
    }
    Ok(())
}

/// The signed transaction spends the payment output alone and pays the
/// refund at output 0.
fn check_signed(raw: &[u8], refund: &Refund<'_>) -> Result<(), String> {
    let tx = Transaction::from_binary(raw).map_err(|e| format!("the signed refund: {e}"))?;
    if tx.inputs().len() != 1 {
        return Err(format!(
            "the signed refund has {} inputs",
            tx.inputs().len()
        ));
    }
    let input = &tx.inputs()[0];
    let txid = input
        .get_source_txid()
        .map_err(|e| e.to_string())?
        .to_string();
    if !txid.eq_ignore_ascii_case(&refund.payment.txid)
        || input.source_output_index != refund.payment.vout
    {
        return Err("the signed refund does not spend the payment output".into());
    }
    let first = tx
        .outputs()
        .first()
        .ok_or("the signed refund has no outputs")?;
    if first.satoshis != Some(refund.satoshis)
        || !hex::encode(first.locking_script.to_binary())
            .eq_ignore_ascii_case(refund.locking_script)
    {
        return Err("the signed refund's output 0 is not the refund".into());
    }
    Ok(())
}

/// The template's `inputBeef` with the signed refund merged in, as AtomicBEEF
/// for `txid`.
pub(super) fn atomic_beef(
    template: &Value,
    signed_tx: Vec<u8>,
    txid: &str,
) -> Result<Vec<u8>, RefundError> {
    atomic_with(template_beef(template)?, signed_tx, txid)
}

/// The template's `inputBeef`.
pub(super) fn template_beef(template: &Value) -> Result<Beef, RefundError> {
    let input_beef = template
        .get("inputBeef")
        .and_then(|v| v.as_array())
        .ok_or(RefundError::BeefConstruction("Missing inputBeef".into()))?;
    let bytes = input_beef
        .iter()
        .enumerate()
        .map(|(i, v)| {
            v.as_u64()
                .and_then(|n| u8::try_from(n).ok())
                .ok_or_else(|| {
                    RefundError::BeefConstruction(format!(
                        "inputBeef[{}]: invalid byte value: {}",
                        i, v
                    ))
                })
        })
        .collect::<Result<Vec<u8>, _>>()?;
    Beef::from_binary(&bytes).map_err(|e| RefundError::BeefConstruction(e.to_string()))
}

/// `beef` with the signed refund merged in, as AtomicBEEF for `txid`.
pub(super) fn atomic_with(
    mut beef: Beef,
    signed_tx: Vec<u8>,
    txid: &str,
) -> Result<Vec<u8>, RefundError> {
    beef.merge_raw_tx(signed_tx, None)
        .map_err(|e| RefundError::BeefConstruction(e.to_string()))?;
    let subject =
        bsv_sdk::Txid::from_hex(txid).map_err(|e| RefundError::BeefConstruction(e.to_string()))?;
    beef.to_binary_atomic(subject)
        .map_err(|e| RefundError::BeefConstruction(e.to_string()))
}

/// The server's log when its `processAction` answer lists the refund `txid`
/// as `failed`.
pub(super) fn failed_in_answer(answer: &Value, txid: &str) -> Option<String> {
    let failed = answer
        .get("sendWithResults")
        .and_then(|v| v.as_array())?
        .iter()
        .any(|r| {
            r.get("txid")
                .and_then(|v| v.as_str())
                .is_some_and(|t| t.eq_ignore_ascii_case(txid))
                && r.get("status").and_then(|v| v.as_str()) == Some("failed")
        });
    failed.then(|| {
        answer
            .get("log")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    })
}

/// The `listActions` arguments: the refund's label, read page by page.
fn list_actions_args(payment: &PaymentOutpoint) -> Value {
    json!({
        "labels": [payment.refund_label()],
        "labelQueryMode": "any",
    })
}

/// The status of the action `refund_txid` in a `listActions` answer: of
/// several actions with that txid, the most advanced status any of them
/// shows.
fn status_from_list(result: &Value, refund_txid: &str) -> Result<RefundStatus, PaymentRefundError> {
    let actions = result
        .get("actions")
        .and_then(|v| v.as_array())
        .ok_or_else(|| PaymentRefundError::ListActions("no actions list".into()))?;
    let action = actions
        .iter()
        .filter(|a| {
            a.get("txid")
                .and_then(|v| v.as_str())
                .is_some_and(|t| t.eq_ignore_ascii_case(refund_txid))
        })
        .max_by_key(|a| {
            super::recover::advance(a.get("status").and_then(|v| v.as_str()).unwrap_or(""))
        });
    Ok(match action {
        None => RefundStatus::Missing,
        Some(a) => match a.get("status").and_then(|v| v.as_str()) {
            Some("unproven") | Some("completed") => RefundStatus::Taken,
            Some("sending") => RefundStatus::NotTaken,
            Some("failed") => RefundStatus::Failed,
            _ => RefundStatus::Unknown,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bsv_middleware_core::brc29::expected_locking_script;
    use bsv_sdk::script::{LockingScript, UnlockingScript};
    use bsv_sdk::transaction::{MerklePath, TransactionInput, TransactionOutput};

    const SERVER_KEY: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const CLIENT_KEY: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const PAYMENT_PREFIX: &str = "AuW008NjJR5zmQ1fBXXsJeQyesmDn08TIPl82TlMe9Y=";
    const PAYMENT_SUFFIX: &str = "Gt1QNh3NX8z6RbHpOy38SzfTzBC4nr2/awhY+Iufi9c=";

    fn identity(key: &str) -> String {
        PrivateKey::from_hex(key).unwrap().public_key().to_hex()
    }

    fn payment() -> PaymentOutpoint {
        PaymentOutpoint {
            txid: "ab".repeat(32),
            vout: 0,
        }
    }

    /// One output of the stub's wallet.
    struct Coin {
        txid: String,
        vout: u32,
        satoshis: u64,
        locking_script: String,
        sender_identity_key: Option<String>,
    }

    /// A stub of the storage server's `createAction`, written from its steps
    /// (lock each named input; while the inputs do not cover the outputs and
    /// the fee, select one more coin; change is what is left; no change
    /// output at 0): every input counted at a 106-byte unlock, the outputs
    /// counted with one change output, 101 satoshis per 1,000 bytes rounded
    /// up. Its own arithmetic, not this module's.
    struct StubStorage {
        coins: Vec<Coin>,
    }

    impl StubStorage {
        /// The template, and whether a coin was selected beside the named
        /// inputs.
        fn create_action(&self, args: &Value) -> (Value, bool) {
            let outputs = args["outputs"].as_array().unwrap();
            let out_total: u64 = outputs
                .iter()
                .map(|o| o["satoshis"].as_u64().unwrap())
                .sum();
            let out_bytes: u64 = outputs
                .iter()
                .map(|o| {
                    let len = o["lockingScript"].as_str().unwrap().len() as u64 / 2;
                    8 + 1 + len
                })
                .sum();
            let mut used: Vec<&Coin> = args["inputs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| {
                    let op = i["outpoint"].as_str().unwrap();
                    self.coins
                        .iter()
                        .find(|c| format!("{}.{}", c.txid, c.vout) == op)
                        .expect("named input is tracked")
                })
                .collect();
            let named = used.len();
            let fee = |n_in: usize| {
                let size = 4 + 1 + 1 + 4 + n_in as u64 * (32 + 4 + 1 + 106 + 4) + out_bytes + 34;
                (size * 101).div_ceil(1000)
            };
            loop {
                let have: u64 = used.iter().map(|c| c.satoshis).sum();
                if have >= out_total + fee(used.len()) {
                    break;
                }
                let next = self
                    .coins
                    .iter()
                    .find(|c| !used.iter().any(|u| std::ptr::eq(*u, *c)))
                    .expect("a coin to select");
                used.push(next);
            }
            let have: u64 = used.iter().map(|c| c.satoshis).sum();
            let change = have - out_total - fee(used.len());
            let mut outs: Vec<Value> = outputs
                .iter()
                .map(|o| json!({"satoshis": o["satoshis"], "lockingScript": o["lockingScript"]}))
                .collect();
            if change > 0 {
                outs.push(json!({
                    "satoshis": change, "lockingScript": "",
                    "derivationSuffix": "Y2hhbmdl", "purpose": "change",
                }));
            }
            let inputs: Vec<Value> = used
                .iter()
                .enumerate()
                .map(|(vin, c)| {
                    json!({
                        "vin": vin, "sourceTxid": c.txid, "sourceVout": c.vout,
                        "sourceSatoshis": c.satoshis, "sourceLockingScript": c.locking_script,
                        "unlockingScriptLength": 106, "providedBy": "storage", "type": "P2PKH",
                        "derivationPrefix": PAYMENT_PREFIX, "derivationSuffix": PAYMENT_SUFFIX,
                        "senderIdentityKey": c.sender_identity_key,
                    })
                })
                .collect();
            let template = json!({
                "reference": "ref", "version": 1, "lockTime": 0,
                "derivationPrefix": "c2VydmVy", "inputs": inputs, "outputs": outs,
            });
            (template, used.len() > named)
        }
    }

    /// The stub holding a client's BRC-29 payment of `payment_satoshis` to
    /// the server at `<txid>.0`, and one more coin of the server's.
    fn stub_with_payment(payment_satoshis: u64) -> (StubStorage, PaymentOutpoint) {
        let client = identity(CLIENT_KEY);
        let script =
            expected_locking_script(SERVER_KEY, &client, PAYMENT_PREFIX, PAYMENT_SUFFIX).unwrap();
        let payment = PaymentOutpoint {
            txid: "cd".repeat(32),
            vout: 0,
        };
        let coins = vec![
            Coin {
                txid: payment.txid.clone(),
                vout: 0,
                satoshis: payment_satoshis,
                locking_script: script.clone(),
                sender_identity_key: Some(client),
            },
            Coin {
                txid: "ef".repeat(32),
                vout: 1,
                satoshis: 1_000_000,
                locking_script: script,
                sender_identity_key: None,
            },
        ];
        (StubStorage { coins }, payment)
    }

    fn refund_script() -> String {
        let wallet = ProtoWallet::new(Some(PrivateKey::from_hex(SERVER_KEY).unwrap()));
        refund_locking_script(&wallet, &identity(CLIENT_KEY), "p", "s").unwrap()
    }

    /// What the fake server's `processAction` answers.
    #[derive(Clone, Copy)]
    enum Answer {
        /// The server's answer for a refund it stored: `sending`.
        Sending,
        /// The server's answer when its own script check refused the refund.
        Failed,
        /// The call fails.
        Error,
        /// The server takes the refund (`unproven`), and its answer is lost.
        Dropped,
    }

    /// The stub's template written in the server's shape: every member of
    /// its input and output records, and the `inputBeef` bytes.
    fn server_shape(mut template: Value, input_beef: Option<&[u8]>) -> Value {
        for input in template["inputs"].as_array_mut().unwrap() {
            let input = input.as_object_mut().unwrap();
            input.remove("type");
            input.insert("inputType".into(), json!("P2PKH"));
            input.insert("sourceTransaction".into(), Value::Null);
            input.insert("spendingDescription".into(), json!("payment refunded"));
        }
        for (vout, output) in template["outputs"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .enumerate()
        {
            let change = output["lockingScript"] == json!("");
            let output = output.as_object_mut().unwrap();
            output.insert("vout".into(), json!(vout));
            output.insert("tags".into(), json!([]));
            output.insert("customInstructions".into(), Value::Null);
            if change {
                output.insert("providedBy".into(), json!("storage"));
                output.insert("basket".into(), json!("default"));
                output.insert("outputDescription".into(), json!(""));
            } else {
                output.insert("providedBy".into(), json!("you"));
                output.insert("purpose".into(), Value::Null);
                output.insert("derivationSuffix".into(), Value::Null);
                output.insert("basket".into(), Value::Null);
                output.insert("outputDescription".into(), json!("BRC-29 refund payment"));
            }
        }
        template["inputBeef"] = match input_beef {
            Some(bytes) => json!(bytes),
            None => Value::Null,
        };
        template["noSendChangeOutputVouts"] = Value::Null;
        template
    }

    /// A fake storage server: the stub's `createAction` in the server's
    /// shape, and a record of every call.
    struct FakeServer {
        stub: StubStorage,
        payment: PaymentOutpoint,
        input_beef: Vec<u8>,
        answer: Answer,
        calls: Vec<String>,
        processed: Option<String>,
        processed_raw: Option<Vec<u8>>,
        /// The label of the action `createAction` made.
        label: Option<String>,
        /// The payment's transaction, as `getBeefForTxid` serves it.
        parent_raw: Vec<u8>,
        /// Its merkle path (hex), when the payment is proven.
        parent_proof: Option<String>,
        /// The status the server lists the action under, in place of the
        /// one its `processAction` answer implies.
        listed_status: Option<&'static str>,
        /// The server's refusal of `createAction`.
        refusal: Option<Refusal>,
        /// Why every `abortAction` call fails, when it does.
        abort_fails: Option<&'static str>,
        /// Every `getBeefForTxid` call fails.
        beef_fails: bool,
        /// `getBeefForTxid` serves nothing for the refund.
        refund_unserved: bool,
    }

    impl RefundStorage for FakeServer {
        async fn create_action(&mut self, args: Value) -> Result<Value, Refusal> {
            self.calls.push("createAction".into());
            if let Some(refusal) = &self.refusal {
                return Err(refusal.clone());
            }
            self.label = args["labels"][0].as_str().map(str::to_string);
            let (template, _) = self.stub.create_action(&args);
            Ok(server_shape(template, Some(&self.input_beef)))
        }

        async fn abort_action(&mut self, reference: &str) {
            self.calls.push(format!("abortAction {reference}"));
        }

        async fn try_abort_action(&mut self, reference: &str) -> Result<(), String> {
            self.abort_action(reference).await;
            self.abort_fails.map_or(Ok(()), |why| Err(why.into()))
        }

        async fn process_action(&mut self, args: Value) -> Result<Value, String> {
            self.calls.push("processAction".into());
            let raw: Vec<u8> = serde_json::from_value(args["rawTx"].clone()).unwrap();
            let txid = args["txid"].as_str().unwrap().to_string();
            assert_eq!(signer::compute_txid(&raw), txid);
            self.processed = Some(txid.clone());
            self.processed_raw = Some(raw.clone());
            match self.answer {
                Answer::Sending => Ok(json!({
                    "sendWithResults": [{"txid": txid, "status": "sending"}],
                    "notDelayedResults": null, "log": null,
                })),
                Answer::Failed => Ok(json!({
                    "sendWithResults": [{"txid": txid, "status": "failed"}],
                    "notDelayedResults": null, "log": "script refused",
                })),
                Answer::Error | Answer::Dropped => Err("RPC error: connection reset".into()),
            }
        }

        async fn relinquish_output(&mut self, output: &str) {
            self.calls.push(format!("relinquishOutput {output}"));
        }
    }

    /// The failed-actions label of the reference (`specOpFailedActions`),
    /// as `bsv-wallet-infra-cloudflare` serves it.
    const FAILED_ACTIONS_LABEL_ID: &str =
        "97d4eb1e49215e3374cc2c1939a7c43a55e95c7427bf2d45ed63e3b4e0c88153";

    /// Whether the server lists `action` for `args`, as
    /// `bsv-wallet-infra-cloudflare` 0.7.11 does: a `failed` action only
    /// when the failed-actions label is named, any other only when it is
    /// not.
    fn served_in(args: &Value, action: &Value) -> bool {
        let failed_only = args["labels"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l == FAILED_ACTIONS_LABEL_ID);
        (action["status"] == "failed") == failed_only
    }

    /// An action as the server lists it before it was signed: no txid.
    fn no_txid(mut action: Value) -> Value {
        action["txid"] = json!("");
        action
    }

    /// The server's reads: the action it holds under the label, as its
    /// `listActions` lists it, and the transactions it serves by
    /// `getBeefForTxid`.
    impl RecoverStorage for FakeServer {
        async fn list_actions(&mut self, args: Value) -> Result<Value, String> {
            self.calls.push("listActions".into());
            assert_eq!(args["includeOutputs"], json!(true));
            assert_eq!(args["includeOutputLockingScripts"], json!(true));
            let asked = args["labels"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(Value::as_str)
                .find(|l| *l != FAILED_ACTIONS_LABEL_ID)
                .unwrap();
            let status = match (self.listed_status, self.answer) {
                (Some(status), _) => status,
                (None, Answer::Failed) => "failed",
                (None, Answer::Sending) => "sending",
                (None, Answer::Error | Answer::Dropped) => "unproven",
            };
            let actions = match (&self.label, &self.processed_raw) {
                (Some(label), Some(raw)) if label == asked => {
                    vec![listed_action(raw, status)]
                }
                _ => vec![],
            };
            let actions: Vec<Value> = actions
                .into_iter()
                .filter(|a| served_in(&args, a))
                .collect();
            Ok(json!({"totalActions": actions.len(), "actions": actions}))
        }

        async fn get_beef_for_txid(&mut self, txid: &str) -> Result<Value, String> {
            self.calls.push(format!("getBeefForTxid {txid}"));
            if self.beef_fails {
                return Err("RPC error: connection reset".into());
            }
            if Some(txid) == self.processed.as_deref() {
                if self.refund_unserved {
                    return Ok(Value::Null);
                }
                let raw = self.processed_raw.clone().unwrap();
                return Ok(json!({"txid": txid, "rawTx": hex::encode(raw),
                                 "merklePath": null, "proven": false}));
            }
            if txid == self.payment.txid {
                return Ok(json!({"txid": txid, "rawTx": hex::encode(&self.parent_raw),
                                 "merklePath": self.parent_proof,
                                 "proven": self.parent_proof.is_some()}));
            }
            Ok(Value::Null)
        }
    }

    /// An action as the server's `listActions` lists it, with its outputs
    /// and their locking scripts.
    fn listed_action(raw: &[u8], status: &str) -> Value {
        let tx = Transaction::from_binary(raw).unwrap();
        let outputs: Vec<Value> = tx
            .outputs()
            .iter()
            .enumerate()
            .map(|(i, o)| {
                json!({
                    "outputIndex": i, "satoshis": o.satoshis,
                    "spendable": false, "outputDescription": "", "basket": "",
                    "tags": [],
                    "lockingScript": hex::encode(o.locking_script.to_binary()),
                })
            })
            .collect();
        json!({
            "txid": tx.id(), "satoshis": -1, "status": status,
            "isOutgoing": true, "description": "a refund", "version": 1,
            "lockTime": 0, "outputs": outputs,
        })
    }

    /// A server holding several actions under one label, listed newest
    /// first as the server lists them (a `failed` one only under the
    /// failed-actions label), each served by `getBeefForTxid`, and the
    /// proven payment they spend.
    struct Listed {
        /// The actions as `listActions` lists them, newest first.
        actions: Vec<Value>,
        /// The transactions `getBeefForTxid` serves.
        raws: Vec<Vec<u8>>,
        parent_txid: String,
        parent_raw: Vec<u8>,
        parent_proof: Option<String>,
        /// The `listActions` arguments, as sent.
        sent: Vec<Value>,
        /// When not empty, what the server holds at each `listActions`
        /// call in turn, in place of `actions` (the last held after the
        /// last, or each in turn again when `cycle`).
        moves: Vec<Vec<Value>>,
        cycle: bool,
        /// The server does not serve the failed-actions label: it answers
        /// it with the label's ordinary listing.
        ordinary_failed: bool,
    }

    impl Listed {
        /// With `action` listed after the others (older).
        fn with(mut self, action: Value) -> Self {
            self.actions.push(action);
            self
        }
    }

    impl RecoverStorage for Listed {
        async fn list_actions(&mut self, args: Value) -> Result<Value, String> {
            let n = self.sent.len();
            let held = match self.moves.len() {
                0 => &self.actions,
                len if self.cycle => &self.moves[n % len],
                len => &self.moves[n.min(len - 1)],
            };
            let actions: Vec<Value> = held
                .iter()
                .filter(|a| {
                    if self.ordinary_failed {
                        a["status"] != "failed"
                    } else {
                        served_in(&args, a)
                    }
                })
                .cloned()
                .collect();
            let total = actions.len();
            let offset = args["offset"].as_u64().unwrap_or(0) as usize;
            let limit = args["limit"].as_u64().map_or(total, |l| l as usize);
            let page: Vec<Value> = actions.into_iter().skip(offset).take(limit).collect();
            self.sent.push(args);
            Ok(json!({"totalActions": total, "actions": page}))
        }

        async fn get_beef_for_txid(&mut self, txid: &str) -> Result<Value, String> {
            if let Some(raw) = self
                .raws
                .iter()
                .find(|raw| signer::compute_txid(raw) == txid)
            {
                return Ok(json!({"txid": txid, "rawTx": hex::encode(raw),
                                 "merklePath": null, "proven": false}));
            }
            if txid == self.parent_txid {
                return Ok(json!({"txid": txid, "rawTx": hex::encode(&self.parent_raw),
                                 "merklePath": self.parent_proof, "proven": true}));
            }
            Ok(Value::Null)
        }
    }

    /// The refund a recovery answers `Ok` with, and its txid.
    fn txid_of(found: Result<Option<RefundInfo>, PaymentRefundError>) -> String {
        found.unwrap().unwrap().txid
    }

    /// The txids of a [`PaymentRefundError::RefundStands`], sorted.
    fn standing(err: PaymentRefundError) -> Vec<String> {
        match err {
            PaymentRefundError::RefundStands { mut txids, .. } => {
                txids.sort();
                txids
            }
            other => panic!("{other:?}"),
        }
    }

    /// What the door is looking for when it recovers the refund of the
    /// server's payment.
    fn wanted<'a>(payment: &'a PaymentOutpoint, script: &'a str) -> Wanted<'a> {
        let (derivation_prefix, derivation_suffix) = crate::refund::refund_derivation(payment);
        Wanted {
            label: payment.refund_label(),
            locking_script: script,
            spends: Some(payment),
            derivation_prefix,
            derivation_suffix,
            sender_identity_key: identity(SERVER_KEY),
        }
    }

    /// A refund under the rule's derivation against `server`, and the
    /// receipt `Ok` returns for it.
    async fn issue(
        server: &mut FakeServer,
        satoshis: u64,
    ) -> (Result<RefundInfo, PaymentRefundError>, String) {
        let wallet = ProtoWallet::new(Some(PrivateKey::from_hex(SERVER_KEY).unwrap()));
        let client = identity(CLIENT_KEY);
        let p = server.payment.clone();
        let (prefix, suffix, script) = payment_refund_key(&wallet, &client, &p).unwrap();
        let r = refund(&client, &p, 1_000, satoshis, &script);
        let result = refund_with(server, &wallet, &r, "a refund")
            .await
            .map(|sent| {
                let own = identity(SERVER_KEY);
                receipt(prefix, suffix, own, satoshis, sent.txid, &sent.beef)
            });
        (result, script)
    }

    fn same_receipt(a: &RefundInfo, b: &RefundInfo) {
        assert_eq!(a.transaction, b.transaction);
        assert_eq!(a.derivation_prefix, b.derivation_prefix);
        assert_eq!(a.derivation_suffix, b.derivation_suffix);
        assert_eq!(a.sender_identity_key, b.sender_identity_key);
        assert_eq!(a.satoshis, b.satoshis);
        assert_eq!(a.txid, b.txid);
    }

    /// A fake server holding a client's BRC-29 payment of `payment_satoshis`
    /// in a real parent transaction, carried in its `inputBeef`.
    fn server_with_payment(payment_satoshis: u64, answer: Answer) -> FakeServer {
        let client = identity(CLIENT_KEY);
        let script =
            expected_locking_script(SERVER_KEY, &client, PAYMENT_PREFIX, PAYMENT_SUFFIX).unwrap();
        let mut parent = Transaction::new();
        let mut input =
            TransactionInput::new(bsv_sdk::Txid::from_hex(&"00".repeat(32)).unwrap(), 0);
        input.set_unlocking_script(UnlockingScript::new());
        parent.add_input(input).unwrap();
        parent
            .add_output(TransactionOutput::new(
                payment_satoshis,
                LockingScript::from_hex(&script).unwrap(),
            ))
            .unwrap();
        // The payment is mined, alone in its block.
        let proof =
            MerklePath::from_coinbase_txid(bsv_sdk::Txid::from_hex(&parent.id()).unwrap(), 800_000);
        let mut beef = Beef::new();
        let bump = beef.merge_bump(proof.clone());
        beef.merge_raw_tx(parent.to_binary(), Some(bump)).unwrap();
        let payment = PaymentOutpoint {
            txid: parent.id(),
            vout: 0,
        };
        let coins = vec![
            Coin {
                txid: payment.txid.clone(),
                vout: 0,
                satoshis: payment_satoshis,
                locking_script: script.clone(),
                sender_identity_key: Some(client),
            },
            Coin {
                txid: "ef".repeat(32),
                vout: 1,
                satoshis: 1_000_000,
                locking_script: script,
                sender_identity_key: None,
            },
        ];
        FakeServer {
            stub: StubStorage { coins },
            payment,
            input_beef: beef.to_binary().unwrap(),
            answer,
            calls: Vec::new(),
            processed: None,
            processed_raw: None,
            label: None,
            parent_raw: parent.to_binary(),
            parent_proof: Some(proof.to_hex().unwrap()),
            listed_status: None,
            refusal: None,
            abort_fails: None,
            beef_fails: false,
            refund_unserved: false,
        }
    }

    /// Run the refund's steps against `server`.
    async fn run(
        server: &mut FakeServer,
        payment_satoshis: u64,
        satoshis: u64,
    ) -> Result<(String, Vec<u8>), PaymentRefundError> {
        let wallet = ProtoWallet::new(Some(PrivateKey::from_hex(SERVER_KEY).unwrap()));
        let client = identity(CLIENT_KEY);
        let script = refund_script();
        let payment = server.payment.clone();
        let r = refund(&client, &payment, payment_satoshis, satoshis, &script);
        let sent = refund_with(server, &wallet, &r, "a refund").await?;
        Ok((sent.txid, sent.beef))
    }

    /// A refund that returns change names it: its place, its amount, and the
    /// derivation whose key it pays; a full refund has none.
    #[tokio::test]
    async fn the_answer_names_the_changes_derivation() {
        let wallet = ProtoWallet::new(Some(PrivateKey::from_hex(SERVER_KEY).unwrap()));
        let client = identity(CLIENT_KEY);
        for (satoshis, change) in [(977, 0), (600, 377)] {
            let mut server = server_with_payment(1_000, Answer::Sending);
            let p = server.payment.clone();
            let (_, _, script) = payment_refund_key(&wallet, &client, &p).unwrap();
            let r = refund(&client, &p, 1_000, satoshis, &script);
            let Ok(sent) = refund_with(&mut server, &wallet, &r, "a refund").await else {
                panic!("not handed over");
            };
            assert_eq!(sent.spend.fee, 23);
            assert_eq!(sent.spend.charge, None);
            assert_eq!(sent.spend.change, change);
            let tx = Transaction::from_binary(&server.processed_raw.unwrap()).unwrap();
            let named = &sent.spend.change_outputs;
            assert_eq!(named.len(), usize::from(change > 0));
            assert_eq!(tx.outputs().len(), 1 + named.len());
            for output in named {
                assert_eq!((output.vout, output.satoshis), (1, change));
                assert_eq!(output.derivation_prefix, "c2VydmVy");
                assert_eq!(output.derivation_suffix, "Y2hhbmdl");
                let own = expected_locking_script(
                    SERVER_KEY,
                    &identity(SERVER_KEY),
                    &output.derivation_prefix,
                    &output.derivation_suffix,
                )
                .unwrap();
                let paid = &tx.outputs()[output.vout as usize];
                assert_eq!(hex::encode(paid.locking_script.to_binary()), own);
                assert_eq!(paid.satoshis, Some(output.satoshis));
            }
        }
    }

    /// A building answer that is not the server's verified one is the
    /// fault of the call: nothing is signed, no abort is sent, and the error
    /// says so.
    #[tokio::test]
    async fn an_answer_that_does_not_verify_is_not_signed_and_no_abort_is_sent() {
        let text = "Transport error: storage reply is not the server's verified answer: x";
        let mut server = server_with_payment(1_000, Answer::Sending);
        server.refusal = Some(Refusal {
            text: text.into(),
            data: None,
            unverified: true,
        });
        let err = run(&mut server, 1_000, 977).await.unwrap_err();
        let PaymentRefundError::Refund(RefundError::CreateAction(told)) = &err else {
            panic!("{err:?}");
        };
        assert!(told.starts_with(text), "{told}");
        assert!(
            told.contains("nothing was signed and no abort was sent"),
            "{told}"
        );
        assert_eq!(server.calls, vec!["createAction"]);
        assert!(server.processed.is_none());
    }

    /// An abort that fails is told in the error, whichever step the action
    /// was not signed or not sent at.
    #[tokio::test]
    async fn an_abort_that_fails_is_told_in_the_error() {
        let server = || {
            let mut server = server_with_payment(1_000, Answer::Sending);
            server.abort_fails = Some("connection reset");
            server
        };
        let mut another_payer = server();
        another_payer.stub.coins[0].sender_identity_key = Some(identity(SERVER_KEY));
        let mut unsignable = server();
        unsignable.stub.coins[0].locking_script = refund_script();
        let mut no_beef = server();
        no_beef.input_beef = vec![1, 2, 3];
        for mut server in [another_payer, unsignable, no_beef] {
            let err = run(&mut server, 1_000, 600).await.unwrap_err();
            let told = match &err {
                PaymentRefundError::UnexpectedTemplate(text)
                | PaymentRefundError::Refund(RefundError::Signing(text))
                | PaymentRefundError::NotSent { debug: text, .. } => text,
                other => panic!("{other:?}"),
            };
            let why = "; the action was not aborted: connection reset";
            assert!(told.ends_with(why), "{told}");
            assert_eq!(server.calls, vec!["createAction", "abortAction ref"]);
        }
    }

    /// Structural: every call whose answer a refund, its recovery or its
    /// status acts on is read by the verifying path.
    #[test]
    fn a_refunds_reads_are_the_servers_verified_answers() {
        let whole = include_str!("payment.rs");
        let src = &whole[..whole.find("#[cfg(test)]").unwrap()];
        assert_eq!(src.matches(".rpc_call(").count(), 0);
        for method in [
            "makeAvailable",
            "findOrInsertUser",
            "createAction",
            "abortAction",
            "processAction",
            "listActions",
            "getBeefForTxid",
        ] {
            let quoted = format!("\"{method}\"");
            let at = src.find(&quoted).unwrap_or_else(|| panic!("{method}"));
            let call = src[..at].rfind(".rpc_call").unwrap();
            assert!(src[call..at].starts_with(".rpc_call_verified("), "{method}");
        }
    }

    /// The whole flow against the server's shape: the refund is handed over
    /// once, its output relinquished, and its AtomicBEEF carries it.
    #[tokio::test]
    async fn a_refund_runs_against_the_servers_shape() {
        for (payment_satoshis, satoshis) in [(1_000, 977), (1_000, 600)] {
            let mut server = server_with_payment(payment_satoshis, Answer::Sending);
            let (txid, beef) = run(&mut server, payment_satoshis, satoshis).await.unwrap();
            assert_eq!(server.processed.as_deref(), Some(txid.as_str()));
            assert_eq!(
                server.calls,
                vec![
                    "createAction".to_string(),
                    "processAction".into(),
                    format!("relinquishOutput {txid}.0"),
                ]
            );
            let read = Beef::from_binary(&beef).unwrap();
            let txid_of = |hex: &str| bsv_sdk::Txid::from_hex(hex).unwrap();
            assert!(read.find_txid(txid_of(&txid)).is_some());
            assert!(read.find_txid(txid_of(&server.payment.txid)).is_some());
        }
    }

    /// A `failed` answer from `processAction` is an error carrying the
    /// refund's txid and the server's log, never `Ok`.
    #[tokio::test]
    async fn a_failed_answer_is_an_error_carrying_the_txid() {
        let mut server = server_with_payment(1_000, Answer::Failed);
        let err = run(&mut server, 1_000, 977).await.unwrap_err();
        let processed = server.processed.clone().unwrap();
        match &err {
            PaymentRefundError::SendFailed { txid, debug } => {
                assert_eq!(txid, &processed);
                assert_eq!(debug, "script refused");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(err.txid(), Some(processed.as_str()));
        assert_eq!(server.calls, vec!["createAction", "processAction"]);
    }

    /// A failed `processAction` call is an error carrying the refund's txid.
    #[tokio::test]
    async fn a_failed_process_call_carries_the_txid() {
        let mut server = server_with_payment(1_000, Answer::Error);
        let err = run(&mut server, 1_000, 600).await.unwrap_err();
        let processed = server.processed.clone().unwrap();
        assert!(
            matches!(&err, PaymentRefundError::ProcessAction { txid, .. } if *txid == processed),
            "{err:?}"
        );
        assert_eq!(err.txid(), Some(processed.as_str()));
    }

    /// The AtomicBEEF is built before the refund is handed over: when it
    /// cannot be, the action is aborted, `processAction` is never called,
    /// and the error carries the signed refund's txid.
    #[tokio::test]
    async fn the_beef_is_built_before_the_refund_is_handed_over() {
        let mut server = server_with_payment(1_000, Answer::Sending);
        server.input_beef = vec![1, 2, 3];
        let err = run(&mut server, 1_000, 977).await.unwrap_err();
        assert_eq!(server.calls, vec!["createAction", "abortAction ref"]);
        assert!(server.processed.is_none());

        // The signer is deterministic: the same template signs to the same txid.
        let script = refund_script();
        let (t, _) =
            server
                .stub
                .create_action(&create_args(&script, 977, "a refund", &server.payment));
        let wallet = ProtoWallet::new(Some(PrivateKey::from_hex(SERVER_KEY).unwrap()));
        let raw = signer::sign_create_action_template(&wallet, &t).unwrap();
        let signed = signer::compute_txid(&raw);
        assert!(
            matches!(&err, PaymentRefundError::NotSent { txid, .. } if *txid == signed),
            "{err:?}"
        );
        assert_eq!(err.txid(), Some(signed.as_str()));
    }

    /// A template the checks refuse is aborted before anything is signed.
    #[tokio::test]
    async fn another_payer_is_aborted_before_signing() {
        let mut server = server_with_payment(1_000, Answer::Sending);
        server.stub.coins[0].sender_identity_key = Some(identity(SERVER_KEY));
        let err = run(&mut server, 1_000, 600).await.unwrap_err();
        assert!(
            matches!(err, PaymentRefundError::UnexpectedTemplate(_)),
            "{err:?}"
        );
        assert_eq!(err.txid(), None);
        assert_eq!(server.calls, vec!["createAction", "abortAction ref"]);
    }

    #[test]
    fn the_answer_is_read_for_the_refund_only() {
        let txid = "12".repeat(32);
        let failed = |t: &str| json!({"sendWithResults": [{"txid": t, "status": "failed"}]});
        assert_eq!(failed_in_answer(&failed(&txid), &txid).as_deref(), Some(""));
        assert_eq!(
            failed_in_answer(&failed(&txid.to_ascii_uppercase()), &txid).as_deref(),
            Some("")
        );
        assert_eq!(failed_in_answer(&failed(&"34".repeat(32)), &txid), None);
        let sending = json!({"sendWithResults": [{"txid": txid, "status": "sending"}]});
        assert_eq!(failed_in_answer(&sending, &txid), None);
        assert_eq!(failed_in_answer(&json!({}), &txid), None);
        assert_eq!(failed_in_answer(&Value::Null, &txid), None);
    }

    /// The figures of a refund of `satoshis` from `payment`, to the client.
    fn refund<'a>(
        client: &'a str,
        payment: &'a PaymentOutpoint,
        payment_satoshis: u64,
        satoshis: u64,
        locking_script: &'a str,
    ) -> Refund<'a> {
        Refund {
            client_identity_key: client,
            payment,
            payment_satoshis,
            satoshis,
            locking_script,
        }
    }

    #[test]
    fn the_fee_is_23_satoshis() {
        assert_eq!(payment_refund_fee(), 23);
        assert_eq!(largest_full_refund(1_000), 977);
        assert_eq!(largest_full_refund(24), 1);
        assert_eq!(largest_full_refund(23), 0);
        assert_eq!(largest_full_refund(0), 0);
    }

    /// At the largest refund the model of the server's selection adds no
    /// coin and makes no change: the signed refund spends the payment alone
    /// and pays the client all of it but the fee.
    #[test]
    fn at_the_largest_refund_the_model_server_adds_no_coin() {
        for payment_satoshis in [24, 100, 1_000, 123_457, 50_000_000] {
            let (stub, payment) = stub_with_payment(payment_satoshis);
            let largest = largest_full_refund(payment_satoshis);
            let script = refund_script();
            let args = create_args(&script, largest, "refund", &payment);
            let (template, added) = stub.create_action(&args);
            assert!(!added, "a coin was selected at {payment_satoshis}");
            let client = identity(CLIENT_KEY);
            let r = refund(&client, &payment, payment_satoshis, largest, &script);
            check_template(&template, &r).unwrap();

            let wallet = ProtoWallet::new(Some(PrivateKey::from_hex(SERVER_KEY).unwrap()));
            let raw = signer::sign_create_action_template(&wallet, &template).unwrap();
            check_signed(&raw, &r).unwrap();
            let tx = Transaction::from_binary(&raw).unwrap();
            assert_eq!(tx.inputs().len(), 1);
            assert_eq!(tx.inputs()[0].source_output_index, 0);
            assert_eq!(tx.outputs().len(), 1);
            assert_eq!(tx.outputs()[0].satoshis, Some(largest));
            assert_eq!(payment_satoshis - largest, payment_refund_fee());
            assert_eq!(
                hex::encode(tx.outputs()[0].locking_script.to_binary()),
                script
            );
        }
    }

    /// One satoshi above the largest refund, the server would select another
    /// coin: the request is refused before any call, and such a template is
    /// refused too.
    #[test]
    fn above_the_largest_refund_is_refused_before_any_call() {
        let (stub, payment) = stub_with_payment(1_000);
        let script = refund_script();
        let over = largest_full_refund(1_000) + 1;
        match check_request(&payment, 1_000, over) {
            Err(PaymentRefundError::AboveLargest { asked, largest }) => {
                assert_eq!((asked, largest), (978, 977));
            }
            other => panic!("{other:?}"),
        }
        let (template, added) = stub.create_action(&create_args(&script, over, "r", &payment));
        assert!(added);
        let client = identity(CLIENT_KEY);
        let r = refund(&client, &payment, 1_000, over, &script);
        let err = check_template(&template, &r).unwrap_err();
        assert!(err.contains("2 inputs"), "{err}");
        // Signed anyway, such a template is refused before it is handed over.
        let mut template = template;
        template["inputs"][1]["senderIdentityKey"] = json!(client);
        let wallet = ProtoWallet::new(Some(PrivateKey::from_hex(SERVER_KEY).unwrap()));
        let raw = signer::sign_create_action_template(&wallet, &template).unwrap();
        let err = check_signed(&raw, &r).unwrap_err();
        assert!(err.contains("2 inputs"), "{err}");
    }

    /// Below the largest refund the rest returns as the server's change,
    /// which the signer locks to the server's wallet.
    #[test]
    fn below_the_largest_refund_the_rest_is_change() {
        let (stub, payment) = stub_with_payment(1_000);
        let script = refund_script();
        let args = create_args(&script, 600, "refund", &payment);
        let (template, added) = stub.create_action(&args);
        assert!(!added);
        let client = identity(CLIENT_KEY);
        check_template(&template, &refund(&client, &payment, 1_000, 600, &script)).unwrap();
        let wallet = ProtoWallet::new(Some(PrivateKey::from_hex(SERVER_KEY).unwrap()));
        let raw = signer::sign_create_action_template(&wallet, &template).unwrap();
        let tx = Transaction::from_binary(&raw).unwrap();
        assert_eq!(tx.inputs().len(), 1);
        assert_eq!(tx.outputs().len(), 2);
        assert_eq!(tx.outputs()[0].satoshis, Some(600));
        assert_eq!(tx.outputs()[1].satoshis, Some(1_000 - 600 - 23));
        assert_eq!(tx.outputs()[1].locking_script.to_binary().len(), 25);
    }

    #[test]
    fn the_request_checks() {
        assert!(check_request(&payment(), 1_000, 977).is_ok());
        assert!(matches!(
            check_request(&payment(), 1_000, 0),
            Err(PaymentRefundError::ZeroAmount)
        ));
        assert!(matches!(
            check_request(&payment(), 23, 1),
            Err(PaymentRefundError::AboveLargest { largest: 0, .. })
        ));
        for bad in ["", "ab", &"zz".repeat(32), &"ab".repeat(33)] {
            let p = PaymentOutpoint {
                txid: bad.to_string(),
                vout: 0,
            };
            assert!(matches!(
                check_request(&p, 1_000, 1),
                Err(PaymentRefundError::InvalidOutpoint(_))
            ));
        }
    }

    /// The request names the payment output as its one input, labels the
    /// action, and carries the named-inputs member in its options.
    #[test]
    fn the_create_request() {
        let p = PaymentOutpoint {
            txid: "AB".repeat(32),
            vout: 3,
        };
        let args = create_args("76a914", 500, "refund", &p);
        let outpoint = format!("{}.3", "ab".repeat(32));
        assert_eq!(
            args["inputs"],
            json!([{"outpoint": outpoint, "inputDescription": "payment refunded"}])
        );
        assert_eq!(args["labels"], json!([format!("refund {outpoint}")]));
        assert_eq!(args["options"][NAMED_INPUTS_ONLY], json!(true));
        assert_eq!(args["outputs"][0]["satoshis"], json!(500));
        assert_eq!(args["includeAllSourceTransactions"], json!(true));
    }

    /// The server's own argument types read the request, the unknown options
    /// member ignored and the one input kept.
    #[test]
    fn the_wallet_types_read_the_request() {
        let p = payment();
        let args = create_args(&refund_script(), 500, "a refund", &p);
        let read: bsv_sdk::wallet::CreateActionArgs = serde_json::from_value(args).unwrap();
        let inputs = read.inputs.unwrap();
        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs[0].outpoint.to_string(), p.outpoint());
        assert_eq!(read.labels.unwrap(), vec![p.refund_label()]);
    }

    #[test]
    fn an_unavailable_input_is_one_typed_error() {
        let p = payment();
        let text = format!(
            "RPC error: JSON-RPC error -32602: createAction: explicit input {} is unavailable \
             (already spent or locked by transaction_id 7)",
            p.outpoint()
        );
        match classify_create_error(&p, &words(&text)) {
            PaymentRefundError::InputUnavailable { debug } => assert_eq!(debug, text),
            other => panic!("{other:?}"),
        }
        let e = classify_create_error(&p, &words(&text));
        assert_eq!(e.to_string(), "the payment output is unavailable");

        let other = format!("{} is unavailable", "cd".repeat(32));
        assert!(matches!(
            classify_create_error(&p, &words(&other)),
            PaymentRefundError::Refund(RefundError::CreateAction(_))
        ));
        assert!(matches!(
            classify_create_error(&p, &words("Insufficient funds")),
            PaymentRefundError::Refund(RefundError::CreateAction(_))
        ));
    }

    #[test]
    fn the_template_checks() {
        let (stub, p) = stub_with_payment(1_000);
        let script = refund_script();
        let client = identity(CLIENT_KEY);
        let r = refund(&client, &p, 1_000, 600, &script);
        let (good, _) = stub.create_action(&create_args(&script, 600, "r", &p));
        assert!(check_template(&good, &r).is_ok());

        let mut t = good.clone();
        t["inputs"][0]["sourceVout"] = json!(1);
        assert!(check_template(&t, &r).is_err());
        let mut t = good.clone();
        t["inputs"][0]["sourceSatoshis"] = json!(999);
        assert!(check_template(&t, &r).is_err());
        let mut t = good.clone();
        t["outputs"][0]["satoshis"] = json!(601);
        assert!(check_template(&t, &r).is_err());
        let mut t = good.clone();
        t["outputs"][1]["lockingScript"] = json!(script);
        assert!(check_template(&t, &r).is_err());
        let mut t = good.clone();
        let change = t["outputs"][1].clone();
        t["outputs"].as_array_mut().unwrap().push(change);
        assert!(check_template(&t, &r).is_err());
        let mut t = good.clone();
        t["inputs"] = json!([]);
        assert!(check_template(&t, &r).is_err());

        // An input paid by another key, or by none.
        let mut t = good.clone();
        t["inputs"][0]["senderIdentityKey"] = json!(identity(SERVER_KEY));
        let err = check_template(&t, &r).unwrap_err();
        assert!(err.contains("not paid by the client"), "{err}");
        let mut t = good.clone();
        t["inputs"][0]["senderIdentityKey"] = Value::Null;
        assert!(check_template(&t, &r).is_err());
        let mut t = good.clone();
        t["inputs"][0]["senderIdentityKey"] = json!(client.to_ascii_uppercase());
        assert!(check_template(&t, &r).is_ok());

        // A change of any other amount, or none, leaves another fee.
        for change in [376, 378, 0] {
            let mut t = good.clone();
            t["outputs"][1]["satoshis"] = json!(change);
            let err = check_template(&t, &r).unwrap_err();
            assert!(err.contains("the fee is"), "{change}: {err}");
        }
        let mut t = good;
        t["outputs"].as_array_mut().unwrap().truncate(1);
        let err = check_template(&t, &r).unwrap_err();
        assert!(err.contains("the fee is"), "{err}");
    }

    /// The template as the server writes it (every member of its input and
    /// output records, `derivationSuffix: null` on the refund's output, the
    /// `inputBeef` bytes) passes the checks.
    #[test]
    fn the_template_checks_read_the_servers_shape() {
        for (payment_satoshis, satoshis) in [(1_000, 977), (1_000, 600), (24, 1)] {
            let server = server_with_payment(payment_satoshis, Answer::Sending);
            let script = refund_script();
            let client = identity(CLIENT_KEY);
            let p = server.payment.clone();
            let r = refund(&client, &p, payment_satoshis, satoshis, &script);
            let (t, _) = server
                .stub
                .create_action(&create_args(&script, satoshis, "r", &p));
            let t = server_shape(t, Some(&server.input_beef));
            assert_eq!(t["outputs"][0]["derivationSuffix"], Value::Null);
            assert!(t["inputBeef"].is_array());
            check_template(&t, &r).unwrap();
        }
    }

    /// The signed transaction is read back: one input, the payment output,
    /// and the refund at output 0.
    #[test]
    fn the_signed_refund_checks() {
        let (stub, p) = stub_with_payment(1_000);
        let script = refund_script();
        let client = identity(CLIENT_KEY);
        let wallet = ProtoWallet::new(Some(PrivateKey::from_hex(SERVER_KEY).unwrap()));
        let (t, _) = stub.create_action(&create_args(&script, 600, "r", &p));
        let raw = signer::sign_create_action_template(&wallet, &t).unwrap();
        check_signed(&raw, &refund(&client, &p, 1_000, 600, &script)).unwrap();
        assert!(check_signed(&raw, &refund(&client, &p, 1_000, 601, &script)).is_err());
        let other = PaymentOutpoint {
            txid: p.txid.clone(),
            vout: 1,
        };
        let err = check_signed(&raw, &refund(&client, &other, 1_000, 600, &script)).unwrap_err();
        assert!(err.contains("does not spend the payment output"), "{err}");
        assert!(check_signed(&raw[..10], &refund(&client, &p, 1_000, 600, &script)).is_err());
    }

    #[test]
    fn the_status_words() {
        let refund = "12".repeat(32);
        let list = |status: &str| {
            json!({"totalActions": 2, "actions": [
                {"txid": "34".repeat(32), "status": "unproven"},
                {"txid": refund.to_ascii_uppercase(), "status": status},
            ]})
        };
        let read = |status: &str| status_from_list(&list(status), &refund).unwrap();
        assert_eq!(read("unproven"), RefundStatus::Taken);
        assert_eq!(read("completed"), RefundStatus::Taken);
        assert_eq!(read("sending"), RefundStatus::NotTaken);
        assert_eq!(read("failed"), RefundStatus::Failed);
        for other in [
            "unsigned",
            "unprocessed",
            "nosend",
            "nonfinal",
            "",
            "Sending",
        ] {
            assert_eq!(read(other), RefundStatus::Unknown, "{other}");
        }
        let no_status = json!({"actions": [{"txid": refund}]});
        assert_eq!(
            status_from_list(&no_status, &refund).unwrap(),
            RefundStatus::Unknown
        );
        let other_only = json!({"actions": [{"txid": "34".repeat(32), "status": "sending"}]});
        assert_eq!(
            status_from_list(&other_only, &refund).unwrap(),
            RefundStatus::Missing
        );
        assert_eq!(
            status_from_list(&json!({"actions": []}), &refund).unwrap(),
            RefundStatus::Missing
        );
        assert!(matches!(
            status_from_list(&json!({}), &refund),
            Err(PaymentRefundError::ListActions(_))
        ));
    }

    /// The status read from `listActions` as the server writes it.
    #[test]
    fn the_status_reads_the_servers_list() {
        let p = payment();
        let refund = "12".repeat(32);
        let list = json!({
            "totalActions": 2,
            "actions": [
                {"txid": "34".repeat(32), "satoshis": -500, "status": "completed",
                 "isOutgoing": true, "description": "another", "version": 1, "lockTime": 0},
                {"txid": refund, "satoshis": -977, "status": "unproven", "isOutgoing": true,
                 "description": "a refund", "labels": [p.refund_label()],
                 "version": 1, "lockTime": 0},
            ]
        });
        assert_eq!(
            status_from_list(&list, &refund).unwrap(),
            RefundStatus::Taken
        );
        let none = json!({"totalActions": 0, "actions": []});
        assert_eq!(
            status_from_list(&none, &refund).unwrap(),
            RefundStatus::Missing
        );
    }

    #[test]
    fn the_status_request_lists_by_the_label() {
        let p = payment();
        assert_eq!(
            list_actions_args(&p),
            json!({"labels": [p.refund_label()], "labelQueryMode": "any"})
        );
    }

    /// Every refund of a payment output pays the client under the rule's
    /// derivation for that outpoint.
    #[test]
    fn a_refund_pays_under_the_rules_derivation() {
        let wallet = ProtoWallet::new(Some(PrivateKey::from_hex(SERVER_KEY).unwrap()));
        let client = identity(CLIENT_KEY);
        let p = payment();
        let (prefix, suffix, script) = payment_refund_key(&wallet, &client, &p).unwrap();
        assert_eq!(
            (prefix.clone(), suffix.clone()),
            crate::refund::refund_derivation(&p)
        );
        assert_eq!(
            script,
            refund_locking_script(&wallet, &client, &prefix, &suffix).unwrap()
        );
        let again = payment_refund_key(&wallet, &client, &p).unwrap();
        assert_eq!(again, (prefix, suffix, script));
    }

    /// Two refunds of one payment output at two amounts, a full one and a
    /// partial one, pay one locking script.
    #[tokio::test]
    async fn two_refunds_of_one_output_pay_one_script() {
        let wallet = ProtoWallet::new(Some(PrivateKey::from_hex(SERVER_KEY).unwrap()));
        let client = identity(CLIENT_KEY);
        let mut scripts = Vec::new();
        for satoshis in [977, 600] {
            let mut server = server_with_payment(1_000, Answer::Sending);
            let p = server.payment.clone();
            let (_, _, script) = payment_refund_key(&wallet, &client, &p).unwrap();
            let r = refund(&client, &p, 1_000, satoshis, &script);
            refund_with(&mut server, &wallet, &r, "a refund")
                .await
                .unwrap();
            let raw = server.processed_raw.clone().unwrap();
            let tx = Transaction::from_binary(&raw).unwrap();
            assert_eq!(tx.outputs()[0].satoshis, Some(satoshis));
            scripts.push(hex::encode(tx.outputs()[0].locking_script.to_binary()));
        }
        assert_eq!(scripts[0], scripts[1]);
    }

    /// The refund's `processAction` answer is lost after the server took
    /// it: the recovery returns the receipt an undisturbed run returns, for
    /// a full refund and a partial one.
    #[tokio::test]
    async fn a_lost_answer_is_recovered_as_ok_would_have_returned_it() {
        for satoshis in [977, 600] {
            let mut undisturbed = server_with_payment(1_000, Answer::Sending);
            let (ok, _) = issue(&mut undisturbed, satoshis).await;
            let ok = ok.unwrap();

            let mut server = server_with_payment(1_000, Answer::Dropped);
            let (err, script) = issue(&mut server, satoshis).await;
            let err = err.unwrap_err();
            assert!(
                matches!(err, PaymentRefundError::ProcessAction { .. }),
                "{err:?}"
            );
            assert_eq!(err.txid(), Some(ok.txid.as_str()));

            server.calls.clear();
            let paid = server.payment.clone();
            let w = wanted(&paid, &script);
            let recovered = recover_with(&mut server, &w).await.unwrap().unwrap();
            same_receipt(&recovered, &ok);
            assert_eq!(
                server.calls,
                vec![
                    "listActions".to_string(),
                    "listActions".to_string(),
                    "listActions".to_string(),
                    "listActions".to_string(),
                    format!("getBeefForTxid {}", ok.txid),
                    format!("getBeefForTxid {}", server.payment.txid),
                ]
            );

            // A refund the server lists as `sending` is one it took.
            let mut sending = server_with_payment(1_000, Answer::Sending);
            let (_, script) = issue(&mut sending, satoshis).await;
            let paid = sending.payment.clone();
            let w = wanted(&paid, &script);
            let again = recover_with(&mut sending, &w).await.unwrap().unwrap();
            same_receipt(&again, &ok);
        }
    }

    /// The recovery lists the refund's label four times, with the outputs
    /// and their locking scripts: alone (every action but a failed one),
    /// beside the failed-actions label (the failed ones), alone again, and
    /// beside it again; a listing that holds still costs exactly these four
    /// calls, each from the first page.
    #[tokio::test]
    async fn the_recovery_lists_every_action_under_the_label() {
        let server = server_with_payment(1_000, Answer::Sending);
        let p = server.payment.clone();
        let script = refund_script();
        let w = wanted(&p, &script);
        let mut storage = listed(&server, vec![]);
        assert!(recover_with(&mut storage, &w).await.unwrap().is_none());
        let each = |labels: Value| {
            json!({"labels": labels, "labelQueryMode": "any",
                   "includeOutputs": true, "includeOutputLockingScripts": true,
                   "limit": 100, "offset": 0})
        };
        assert_eq!(
            storage.sent,
            vec![
                each(json!([p.refund_label()])),
                each(json!([FAILED_ACTIONS_LABEL_ID, p.refund_label()])),
                each(json!([p.refund_label()])),
                each(json!([FAILED_ACTIONS_LABEL_ID, p.refund_label()])),
            ]
        );
    }

    /// A refund paid under another derivation is not the rule's: `None`.
    #[tokio::test]
    async fn a_refund_under_another_derivation_answers_none() {
        let mut server = server_with_payment(1_000, Answer::Dropped);
        let wallet = ProtoWallet::new(Some(PrivateKey::from_hex(SERVER_KEY).unwrap()));
        let client = identity(CLIENT_KEY);
        let p = server.payment.clone();
        let other = refund_script();
        let r = refund(&client, &p, 1_000, 977, &other);
        refund_with(&mut server, &wallet, &r, "a refund")
            .await
            .unwrap_err();
        let (_, _, rule) = payment_refund_key(&wallet, &client, &p).unwrap();
        let paid = server.payment.clone();
        let w = wanted(&paid, &rule);
        assert!(recover_with(&mut server, &w).await.unwrap().is_none());
    }

    /// From a payment, a failed refund alone, or none at all, answers
    /// `None`: a refund issued again spends the same output, so at most one
    /// is mined. An action not yet decided (`unsigned`, `unprocessed`,
    /// `nosend`, `nonfinal`) stands.
    #[tokio::test]
    async fn from_a_payment_a_failed_refund_alone_answers_none() {
        let mut failed = server_with_payment(1_000, Answer::Failed);
        let (_, script) = issue(&mut failed, 977).await;
        let paid = failed.payment.clone();
        let w = wanted(&paid, &script);
        assert!(recover_with(&mut failed, &w).await.unwrap().is_none());

        let mut server = server_with_payment(1_000, Answer::Dropped);
        let (_, script) = issue(&mut server, 977).await;
        server.listed_status = Some("failed");
        let paid = server.payment.clone();
        let w = wanted(&paid, &script);
        assert!(recover_with(&mut server, &w).await.unwrap().is_none());

        for status in ["unsigned", "unprocessed", "nosend", "nonfinal"] {
            let mut server = server_with_payment(1_000, Answer::Dropped);
            let (err, script) = issue(&mut server, 977).await;
            let txid = err.unwrap_err().txid().unwrap().to_string();
            server.listed_status = Some(status);
            let paid = server.payment.clone();
            let w = wanted(&paid, &script);
            let err = recover_with(&mut server, &w).await.unwrap_err();
            assert_eq!(standing(err), vec![txid], "{status}");
        }

        let mut none = server_with_payment(1_000, Answer::Sending);
        let script = payment_refund_key(
            &ProtoWallet::new(Some(PrivateKey::from_hex(SERVER_KEY).unwrap())),
            &identity(CLIENT_KEY),
            &none.payment,
        )
        .unwrap()
        .2;
        let paid = none.payment.clone();
        let w = wanted(&paid, &script);
        assert!(recover_with(&mut none, &w).await.unwrap().is_none());
        assert_eq!(
            none.calls,
            vec!["listActions", "listActions", "listActions", "listActions"]
        );
    }

    /// A transaction that does not spend the payment output is not its
    /// refund, even under its label and paying its key.
    #[tokio::test]
    async fn a_refund_of_another_output_answers_none() {
        let mut server = server_with_payment(1_000, Answer::Dropped);
        let (_, script) = issue(&mut server, 977).await;
        let other = PaymentOutpoint {
            txid: server.payment.txid.clone(),
            vout: 1,
        };
        let paid = server.payment.clone();
        let mut w = wanted(&paid, &script);
        w.spends = Some(&other);
        assert!(recover_with(&mut server, &w).await.unwrap().is_none());
    }

    /// While an unproven ancestor has an input the server does not serve,
    /// the AtomicBEEF cannot be built: the refund stands, its txid named,
    /// never a receipt that does not verify and never an error that means
    /// "not sent".
    #[tokio::test]
    async fn an_unserved_ancestor_answers_that_the_refund_stands() {
        let mut server = server_with_payment(1_000, Answer::Dropped);
        server.parent_proof = None;
        let (err, script) = issue(&mut server, 977).await;
        let txid = err.unwrap_err().txid().unwrap().to_string();
        let paid = server.payment.clone();
        let w = wanted(&paid, &script);
        let err = recover_with(&mut server, &w).await.unwrap_err();
        assert_eq!(err.txid(), Some(txid.as_str()));
        assert_eq!(standing(err), vec![txid]);
    }

    /// A taken refund whose transaction is not served now, by a failed
    /// call or by no answer, stands: the recovery never answers
    /// `BeefConstruction`.
    #[tokio::test]
    async fn a_taken_refund_not_served_now_stands() {
        for (beef_fails, refund_unserved) in [(true, false), (false, true)] {
            let mut server = server_with_payment(1_000, Answer::Dropped);
            let (err, script) = issue(&mut server, 977).await;
            let txid = err.unwrap_err().txid().unwrap().to_string();
            server.beef_fails = beef_fails;
            server.refund_unserved = refund_unserved;
            let paid = server.payment.clone();
            let w = wanted(&paid, &script);
            let err = recover_with(&mut server, &w).await.unwrap_err();
            assert!(err.to_string().contains("stands"), "{err}");
            assert_eq!(standing(err), vec![txid]);
        }
    }

    /// Two refunds of one payment, at 977 and 600 satoshis, each signed
    /// against its own server: their transactions, the payment's, and
    /// the rule's locking script.
    async fn two_refunds_of_one_payment() -> (Vec<u8>, Vec<u8>, FakeServer, String) {
        let mut a = server_with_payment(1_000, Answer::Sending);
        let (_, script) = issue(&mut a, 977).await;
        let mut b = server_with_payment(1_000, Answer::Sending);
        issue(&mut b, 600).await.0.unwrap();
        assert_eq!(a.payment, b.payment);
        (
            a.processed_raw.clone().unwrap(),
            b.processed_raw.clone().unwrap(),
            a,
            script,
        )
    }

    fn listed(server: &FakeServer, actions: Vec<(&'static str, Vec<u8>)>) -> Listed {
        Listed {
            actions: actions
                .iter()
                .map(|(status, raw)| listed_action(raw, status))
                .collect(),
            raws: actions.into_iter().map(|(_, raw)| raw).collect(),
            sent: vec![],
            moves: vec![],
            cycle: false,
            ordinary_failed: false,
            parent_txid: server.payment.txid.clone(),
            parent_raw: server.parent_raw.clone(),
            parent_proof: server.parent_proof.clone(),
        }
    }

    /// Two refunds of one payment handed to the server: a `completed` one
    /// is answered; with none completed and one taken, both stand, whatever
    /// the other's status (`sending`, `unproven`, or `failed` with a txid);
    /// with none taken, `failed` ones answer `None` unless an undecided one
    /// stands beside them.
    #[tokio::test]
    async fn two_refunds_of_one_payment_answer_the_completed_one_or_stand() {
        let (older, newer, server, script) = two_refunds_of_one_payment().await;
        let older_txid = signer::compute_txid(&older);
        let newer_txid = signer::compute_txid(&newer);
        let paid = server.payment.clone();
        let w = wanted(&paid, &script);

        for (actions, expected) in [
            (
                vec![("sending", newer.clone()), ("completed", older.clone())],
                &older_txid,
            ),
            (
                vec![("completed", newer.clone()), ("unproven", older.clone())],
                &newer_txid,
            ),
        ] {
            let mut storage = listed(&server, actions);
            assert_eq!(&txid_of(recover_with(&mut storage, &w).await), expected);
        }

        let mut both = vec![older_txid.clone(), newer_txid.clone()];
        both.sort();
        for (a, b) in [
            ("sending", "sending"),
            ("unproven", "unproven"),
            ("completed", "completed"),
            ("unproven", "sending"),
            ("sending", "unproven"),
            ("unproven", "failed"),
            ("failed", "unproven"),
        ] {
            let mut storage = listed(&server, vec![(a, newer.clone()), (b, older.clone())]);
            let err = recover_with(&mut storage, &w).await.unwrap_err();
            assert_eq!(err.txid(), None);
            assert!(
                err.to_string()
                    .contains("which one the chain takes is not decided"),
                "{err}"
            );
            assert_eq!(standing(err), both, "{a} {b}");
        }

        for (a, b) in [(&newer, &older), (&older, &newer)] {
            let mut storage = listed(&server, vec![("failed", a.clone()), ("failed", b.clone())]);
            assert!(recover_with(&mut storage, &w).await.unwrap().is_none());

            let mut storage = listed(&server, vec![("failed", a.clone())])
                .with(no_txid(listed_action(b, "unsigned")));
            assert!(matches!(
                recover_with(&mut storage, &w).await,
                Err(PaymentRefundError::RefundStands { .. })
            ));
        }
    }

    /// The same for two refunds from the server's coins that reused one
    /// derivation: a `completed` one is answered; with none completed,
    /// both stand.
    #[tokio::test]
    async fn two_refunds_under_one_derivation_answer_the_completed_one_or_stand() {
        let wallet = ProtoWallet::new(Some(PrivateKey::from_hex(SERVER_KEY).unwrap()));
        let client = identity(CLIENT_KEY);
        let prefix = to_base64(&[7u8; 32]);
        let suffix = to_base64(&[9u8; 32]);
        let label = crate::refund::derivation::derivation_label(&prefix, &suffix).unwrap();
        let script = refund_locking_script(&wallet, &client, &prefix, &suffix).unwrap();
        let labels = [label.clone()];
        let mut raws = Vec::new();
        for satoshis in [600, 500] {
            let mut server = server_with_payment(1_000, Answer::Sending);
            crate::refund::refund_from_coins(&mut server, &wallet, &script, satoshis, "r", &labels)
                .await
                .unwrap();
            raws.push(server.processed_raw.clone().unwrap());
        }
        let (older, newer) = (raws[0].clone(), raws[1].clone());
        let server = server_with_payment(1_000, Answer::Sending);
        let w = Wanted {
            label,
            locking_script: &script,
            spends: None,
            derivation_prefix: prefix,
            derivation_suffix: suffix,
            sender_identity_key: identity(SERVER_KEY),
        };
        let older_txid = signer::compute_txid(&older);
        let mut storage = listed(
            &server,
            vec![("sending", newer.clone()), ("completed", older.clone())],
        );
        assert_eq!(txid_of(recover_with(&mut storage, &w).await), older_txid);
        let mut both = vec![older_txid, signer::compute_txid(&newer)];
        both.sort();
        for (a, b) in [
            ("unproven", "unproven"),
            ("sending", "unproven"),
            ("unproven", "sending"),
            ("failed", "failed"),
        ] {
            let mut storage = listed(&server, vec![(a, newer.clone()), (b, older.clone())]);
            let err = recover_with(&mut storage, &w).await.unwrap_err();
            assert!(err.to_string().contains("both can be mined"), "{err}");
            assert_eq!(standing(err), both, "{a} {b}");
        }
    }

    /// Two refunds from the server's coins under one derivation the door
    /// chose, at 600 and 500 satoshis, each signed against its own server:
    /// the older, the newer, a server holding the proven payment, and what
    /// the recovery by that derivation looks for.
    async fn two_refunds_under_one_derivation() -> (Vec<u8>, Vec<u8>, FakeServer, Wanted<'static>) {
        let wallet = ProtoWallet::new(Some(PrivateKey::from_hex(SERVER_KEY).unwrap()));
        let client = identity(CLIENT_KEY);
        let prefix = to_base64(&[7u8; 32]);
        let suffix = to_base64(&[9u8; 32]);
        let label = crate::refund::derivation::derivation_label(&prefix, &suffix).unwrap();
        let script: &'static str = Box::leak(
            refund_locking_script(&wallet, &client, &prefix, &suffix)
                .unwrap()
                .into_boxed_str(),
        );
        let labels = [label.clone()];
        let mut raws = Vec::new();
        for satoshis in [600, 500] {
            let mut server = server_with_payment(1_000, Answer::Sending);
            crate::refund::refund_from_coins(&mut server, &wallet, script, satoshis, "r", &labels)
                .await
                .unwrap();
            raws.push(server.processed_raw.clone().unwrap());
        }
        let w = Wanted {
            label,
            locking_script: script,
            spends: None,
            derivation_prefix: prefix,
            derivation_suffix: suffix,
            sender_identity_key: identity(SERVER_KEY),
        };
        (
            raws[0].clone(),
            raws[1].clone(),
            server_with_payment(1_000, Answer::Sending),
            w,
        )
    }

    /// By derivation, a refund handed to the server stands until the
    /// server takes it: `sending` answers its receipt, and once it is
    /// `failed` with its txid it stands, never `None` (the server may send
    /// it after all, and a refund issued again spends other coins).
    #[tokio::test]
    async fn by_derivation_a_failed_refund_with_its_txid_stands() {
        let (older, _, server, w) = two_refunds_under_one_derivation().await;
        let txid = signer::compute_txid(&older);
        let mut storage = listed(&server, vec![("sending", older.clone())]);
        assert_eq!(txid_of(recover_with(&mut storage, &w).await), txid);
        let mut storage = listed(&server, vec![("failed", older)]);
        let err = recover_with(&mut storage, &w).await.unwrap_err();
        assert_eq!(err.txid(), Some(txid.as_str()));
        assert_eq!(standing(err), vec![txid]);
    }

    /// By derivation, an action not yet decided stands, with no txid as
    /// with one; a failed action with no txid was never handed over, and
    /// alone answers `None`.
    #[tokio::test]
    async fn by_derivation_an_undecided_refund_stands() {
        let (older, _, server, w) = two_refunds_under_one_derivation().await;
        let txid = signer::compute_txid(&older);
        for status in ["unsigned", "unprocessed", "nosend", "nonfinal"] {
            let mut storage = listed(&server, vec![(status, older.clone())]);
            let err = recover_with(&mut storage, &w).await.unwrap_err();
            assert_eq!(standing(err), vec![txid.clone()], "{status}");

            let mut storage = listed(&server, vec![]).with(no_txid(listed_action(&older, status)));
            let err = recover_with(&mut storage, &w).await.unwrap_err();
            assert!(standing(err).is_empty(), "{status}");
        }
        let mut storage = listed(&server, vec![]).with(no_txid(listed_action(&older, "failed")));
        assert!(recover_with(&mut storage, &w).await.unwrap().is_none());
    }

    /// By derivation, a failed refund with its txid beside an `unproven`
    /// one stands with both (both can be mined); beside a `completed` one,
    /// the completed one is answered.
    #[tokio::test]
    async fn by_derivation_a_failed_refund_beside_a_taken_one() {
        let (older, newer, server, w) = two_refunds_under_one_derivation().await;
        let mut both = vec![signer::compute_txid(&older), signer::compute_txid(&newer)];
        both.sort();
        let mut storage = listed(
            &server,
            vec![("unproven", newer.clone()), ("failed", older.clone())],
        );
        let err = recover_with(&mut storage, &w).await.unwrap_err();
        assert!(err.to_string().contains("both can be mined"), "{err}");
        assert_eq!(standing(err), both);

        let mut storage = listed(
            &server,
            vec![("completed", newer.clone()), ("failed", older)],
        );
        assert_eq!(
            txid_of(recover_with(&mut storage, &w).await),
            signer::compute_txid(&newer)
        );
    }

    /// By derivation, two `completed` refunds (a derivation used twice):
    /// the one with the smaller txid is answered, in either listing order.
    #[tokio::test]
    async fn by_derivation_two_completed_refunds_answer_the_smaller_txid() {
        let (older, newer, server, w) = two_refunds_under_one_derivation().await;
        let smaller = signer::compute_txid(&older).min(signer::compute_txid(&newer));
        for actions in [
            vec![("completed", newer.clone()), ("completed", older.clone())],
            vec![("completed", older.clone()), ("completed", newer.clone())],
        ] {
            let mut storage = listed(&server, actions);
            assert_eq!(txid_of(recover_with(&mut storage, &w).await), smaller);
        }
    }

    /// From a payment, a failed refund with its txid beside an `unproven`
    /// one stands with both (which one the chain takes is not decided);
    /// beside a `completed` one, the completed one. An action not yet
    /// decided stands, with no txid as with one; one whose bytes spend
    /// another output is not the payment's refund.
    #[tokio::test]
    async fn from_a_payment_a_failed_refund_beside_a_taken_one() {
        let (older, newer, server, script) = two_refunds_of_one_payment().await;
        let paid = server.payment.clone();
        let w = wanted(&paid, &script);
        let mut both = vec![signer::compute_txid(&older), signer::compute_txid(&newer)];
        both.sort();
        let mut storage = listed(
            &server,
            vec![("unproven", newer.clone()), ("failed", older.clone())],
        );
        let err = recover_with(&mut storage, &w).await.unwrap_err();
        assert!(
            err.to_string()
                .contains("which one the chain takes is not decided"),
            "{err}"
        );
        assert_eq!(standing(err), both);

        let mut storage = listed(
            &server,
            vec![("completed", newer.clone()), ("failed", older.clone())],
        );
        assert_eq!(
            txid_of(recover_with(&mut storage, &w).await),
            signer::compute_txid(&newer)
        );

        let mut storage = listed(&server, vec![]).with(no_txid(listed_action(&older, "unsigned")));
        let err = recover_with(&mut storage, &w).await.unwrap_err();
        assert!(standing(err).is_empty());

        let other = PaymentOutpoint {
            txid: paid.txid.clone(),
            vout: 1,
        };
        let mut elsewhere = wanted(&paid, &script);
        elsewhere.spends = Some(&other);
        let mut storage = listed(&server, vec![("unsigned", older)]);
        assert!(recover_with(&mut storage, &elsewhere)
            .await
            .unwrap()
            .is_none());
    }

    /// A taken refund whose served transaction does not match its listing
    /// stands, with its txid, on both paths.
    #[tokio::test]
    async fn a_taken_refund_whose_bytes_do_not_check_stands() {
        let (older, _, server, script) = two_refunds_of_one_payment().await;
        let paid = server.payment.clone();
        let txid = signer::compute_txid(&older);
        let mut action = listed_action(&older, "unproven");
        action["outputs"][0]["satoshis"] = json!(1);
        let mut storage = listed(&server, vec![]).with(action);
        storage.raws.push(older);
        let err = recover_with(&mut storage, &wanted(&paid, &script))
            .await
            .unwrap_err();
        assert_eq!(standing(err), vec![txid]);

        let (older, _, server, w) = two_refunds_under_one_derivation().await;
        let txid = signer::compute_txid(&older);
        let mut action = listed_action(&older, "unproven");
        action["outputs"][0]["satoshis"] = json!(1);
        let mut storage = listed(&server, vec![]).with(action);
        storage.raws.push(older);
        let err = recover_with(&mut storage, &w).await.unwrap_err();
        assert_eq!(standing(err), vec![txid]);
    }

    /// `storage` holding `moves` at its `listActions` calls in turn.
    fn moving(mut storage: Listed, moves: Vec<Vec<Value>>) -> Listed {
        storage.moves = moves;
        storage
    }

    /// An action that changes its status while the recovery lists the
    /// label: the recovery reads the listing again until the label's two
    /// listings agree and the two failed listings agree, and answers from
    /// that picture, never `None` from a moving one.
    #[tokio::test]
    async fn a_listing_that_moves_is_read_again() {
        let (older, _, server, script) = two_refunds_of_one_payment().await;
        let txid = signer::compute_txid(&older);
        let paid = server.payment.clone();
        let from_payment = wanted(&paid, &script);
        let (by_derivation_raw, _, _, by_derivation) = two_refunds_under_one_derivation().await;
        let by_derivation_txid = signer::compute_txid(&by_derivation_raw);
        let at = |raw: &[u8], status: &str| vec![listed_action(raw, status)];

        // failed, then taken, between the first and the second call.
        for (raw, w, txid) in [
            (&older, &from_payment, &txid),
            (&by_derivation_raw, &by_derivation, &by_derivation_txid),
        ] {
            let mut storage = moving(
                listed(&server, vec![("sending", raw.clone())]),
                vec![at(raw, "failed"), at(raw, "sending")],
            );
            assert_eq!(&txid_of(recover_with(&mut storage, w).await), txid);
            assert_eq!(storage.sent.len(), 8);
        }

        // taken, then failed, between the first and the second call.
        let mut storage = moving(
            listed(&server, vec![("failed", by_derivation_raw.clone())]),
            vec![
                at(&by_derivation_raw, "sending"),
                at(&by_derivation_raw, "failed"),
            ],
        );
        let err = recover_with(&mut storage, &by_derivation)
            .await
            .unwrap_err();
        assert_eq!(standing(err), vec![by_derivation_txid.clone()]);
        assert_eq!(storage.sent.len(), 8);

        // failed, then taken, between the second and the third call.
        let mut storage = moving(
            listed(&server, vec![("sending", older.clone())]),
            vec![
                at(&older, "failed"),
                at(&older, "failed"),
                at(&older, "sending"),
            ],
        );
        assert_eq!(
            txid_of(recover_with(&mut storage, &from_payment).await),
            txid
        );
        assert_eq!(storage.sent.len(), 8);

        // taken, then failed, between the second and the third call.
        let mut storage = moving(
            listed(&server, vec![("failed", by_derivation_raw.clone())]),
            vec![
                at(&by_derivation_raw, "sending"),
                at(&by_derivation_raw, "sending"),
                at(&by_derivation_raw, "failed"),
            ],
        );
        let err = recover_with(&mut storage, &by_derivation)
            .await
            .unwrap_err();
        assert_eq!(standing(err), vec![by_derivation_txid.clone()]);
        assert_eq!(storage.sent.len(), 8);
    }

    /// An action listed both under the label and as failed in one picture
    /// that holds still is one refund, at its most advanced status: taken
    /// alone, its receipt; beside a `completed` one, the completed one.
    #[tokio::test]
    async fn an_action_in_both_listings_is_one_refund() {
        let (older, newer, server, script) = two_refunds_of_one_payment().await;
        let txid = signer::compute_txid(&older);
        let paid = server.payment.clone();
        let w = wanted(&paid, &script);
        let at = |raw: &[u8], status: &str| vec![listed_action(raw, status)];
        let mut storage = moving(
            listed(&server, vec![("sending", older.clone())]),
            vec![at(&older, "sending"), at(&older, "failed")],
        );
        storage.cycle = true;
        assert_eq!(txid_of(recover_with(&mut storage, &w).await), txid);
        assert_eq!(storage.sent.len(), 4);

        let mut completed = at(&newer, "completed");
        completed.extend(at(&older, "sending"));
        let mut failed = at(&newer, "completed");
        failed.extend(at(&older, "failed"));
        let mut storage = moving(
            listed(
                &server,
                vec![("completed", newer.clone()), ("sending", older)],
            ),
            vec![completed, failed],
        );
        storage.cycle = true;
        assert_eq!(
            txid_of(recover_with(&mut storage, &w).await),
            signer::compute_txid(&newer)
        );
    }

    /// A storage server that answers the failed-actions label with the
    /// label's ordinary listing lists an action that is not `failed`
    /// under it: both recoveries answer [`PaymentRefundError::ListActions`],
    /// never a receipt, never `RefundStands`, never `None`.
    #[tokio::test]
    async fn a_server_that_does_not_serve_the_failed_actions_label_answers_list_actions() {
        let (older, _, server, script) = two_refunds_of_one_payment().await;
        let paid = server.payment.clone();
        let from_payment = wanted(&paid, &script);
        let (by_derivation_raw, _, _, by_derivation) = two_refunds_under_one_derivation().await;
        for status in ["unproven", "completed", "unsigned"] {
            for (raw, w) in [
                (&older, &from_payment),
                (&by_derivation_raw, &by_derivation),
            ] {
                let mut storage = listed(&server, vec![(status, raw.clone())]);
                storage.ordinary_failed = true;
                let err = recover_with(&mut storage, w).await.unwrap_err();
                assert!(matches!(err, PaymentRefundError::ListActions(_)), "{err:?}");
                assert!(
                    err.to_string()
                        .contains("does not serve the failed-actions label"),
                    "{err}"
                );
            }
        }
    }

    /// A listing that never holds still answers
    /// [`PaymentRefundError::ListActions`] after three rounds.
    #[tokio::test]
    async fn a_listing_that_never_holds_still_answers_list_actions() {
        let (older, _, server, script) = two_refunds_of_one_payment().await;
        let paid = server.payment.clone();
        let w = wanted(&paid, &script);
        let mut storage = moving(
            listed(&server, vec![("sending", older.clone())]),
            vec![
                vec![listed_action(&older, "sending")],
                vec![],
                vec![listed_action(&older, "unproven")],
            ],
        );
        storage.cycle = true;
        let err = recover_with(&mut storage, &w).await.unwrap_err();
        assert!(matches!(err, PaymentRefundError::ListActions(_)), "{err:?}");
        assert!(
            err.to_string().contains("changed while it was read"),
            "{err}"
        );
        assert_eq!(storage.sent.len(), 12);
    }

    /// The txids of `raws`, sorted.
    fn sorted_txids(raws: &[&[u8]]) -> Vec<String> {
        let mut txids: Vec<String> = raws.iter().map(|r| signer::compute_txid(r)).collect();
        txids.sort();
        txids
    }

    /// Beside a taken refund, anything else live under the label stands
    /// with it, on both paths: another taken one, a `failed` one with its
    /// txid, or one not yet decided (with its txid or without). A receipt
    /// is answered for a taken refund only when it stands alone.
    #[tokio::test]
    async fn a_taken_refund_beside_an_undecided_one_stands() {
        let (older, newer, server, script) = two_refunds_of_one_payment().await;
        let paid = server.payment.clone();
        let from_payment = wanted(&paid, &script);
        let (d_older, d_newer, _, by_derivation) = two_refunds_under_one_derivation().await;
        for (older, newer, w) in [
            (&older, &newer, &from_payment),
            (&d_older, &d_newer, &by_derivation),
        ] {
            let both = sorted_txids(&[older, newer]);
            for taken in ["sending", "unproven"] {
                for status in ["unsigned", "unprocessed", "nosend", "nonfinal"] {
                    let mut storage = listed(
                        &server,
                        vec![(taken, newer.clone()), (status, older.clone())],
                    );
                    let err = recover_with(&mut storage, w).await.unwrap_err();
                    assert_eq!(standing(err), both, "{taken} {status}");

                    let mut storage = listed(&server, vec![(taken, newer.clone())])
                        .with(no_txid(listed_action(older, status)));
                    let err = recover_with(&mut storage, w).await.unwrap_err();
                    assert_eq!(
                        standing(err),
                        vec![signer::compute_txid(newer)],
                        "{taken} {status}"
                    );
                }
            }
            // A `completed` one decides.
            let mut storage = listed(
                &server,
                vec![("completed", newer.clone()), ("unsigned", older.clone())],
            );
            assert_eq!(
                txid_of(recover_with(&mut storage, w).await),
                signer::compute_txid(newer)
            );
        }
    }

    /// `action` with its outputs left out of the listing in one of three
    /// ways: no outputs at all, no output 0, output 0 with no locking
    /// script.
    fn without_output_0(mut action: Value, how: usize) -> Value {
        match how {
            0 => {
                action.as_object_mut().unwrap().remove("outputs");
            }
            1 => action["outputs"]
                .as_array_mut()
                .unwrap()
                .retain(|o| o["outputIndex"] != 0),
            _ => {
                action["outputs"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("lockingScript");
            }
        }
        action
    }

    /// An action under the label whose output 0, or its locking script, is
    /// not in the listing is not yet decided, on both paths, unless it is
    /// `failed`: alone it stands, and beside a taken one it stands with
    /// it. A `failed` action is classed by its txid alone, whatever its
    /// outputs: with a txid, from a payment alone it answers `None` and by
    /// derivation alone it stands; with no txid it is not counted.
    #[tokio::test]
    async fn an_action_listed_without_its_output_0_is_undecided() {
        let (older, newer, server, script) = two_refunds_of_one_payment().await;
        let paid = server.payment.clone();
        let from_payment = wanted(&paid, &script);
        let (d_older, d_newer, _, by_derivation) = two_refunds_under_one_derivation().await;
        for (older, newer, w) in [
            (&older, &newer, &from_payment),
            (&d_older, &d_newer, &by_derivation),
        ] {
            let txid = signer::compute_txid(older);
            for how in 0..3 {
                for status in ["sending", "unproven", "completed", "unsigned"] {
                    let mut storage = listed(&server, vec![])
                        .with(without_output_0(listed_action(older, status), how));
                    storage.raws.push(older.clone());
                    let err = recover_with(&mut storage, w).await.unwrap_err();
                    assert_eq!(standing(err), vec![txid.clone()], "{how} {status}");
                }
                let mut storage = listed(&server, vec![])
                    .with(without_output_0(listed_action(older, "failed"), how));
                storage.raws.push(older.clone());
                let found = recover_with(&mut storage, w).await;
                if w.spends.is_some() {
                    assert!(found.unwrap().is_none(), "{how} failed");
                } else {
                    assert_eq!(
                        standing(found.unwrap_err()),
                        vec![txid.clone()],
                        "{how} failed"
                    );
                }
                let mut storage = listed(&server, vec![("unproven", newer.clone())])
                    .with(without_output_0(listed_action(older, "sending"), how));
                storage.raws.push(older.clone());
                let err = recover_with(&mut storage, w).await.unwrap_err();
                assert_eq!(standing(err), sorted_txids(&[older, newer]), "{how}");

                let mut storage = listed(&server, vec![]).with(without_output_0(
                    no_txid(listed_action(older, "failed")),
                    how,
                ));
                assert!(recover_with(&mut storage, w).await.unwrap().is_none());
            }
        }
    }

    /// An action under the label that pays another key.
    fn another_action(i: usize) -> Value {
        json!({
            "txid": format!("{i:064x}"), "satoshis": -1, "status": "completed",
            "isOutgoing": true, "description": "another", "version": 1, "lockTime": 0,
            "outputs": [{"outputIndex": 0, "satoshis": 1, "lockingScript": "51"}],
        })
    }

    /// Every page of a listing is read, by offset: with 100 actions paying
    /// another script listed before it, from a payment the refund on the
    /// second page is found, and by derivation all 101 stand. More than
    /// 1,000 actions under one refund's label is
    /// [`PaymentRefundError::ListActions`].
    #[tokio::test]
    async fn every_page_of_the_listing_is_read() {
        let (older, _, server, script) = two_refunds_of_one_payment().await;
        let paid = server.payment.clone();
        let from_payment = wanted(&paid, &script);
        let (d_older, _, _, by_derivation) = two_refunds_under_one_derivation().await;
        for (raw, w) in [(&older, &from_payment), (&d_older, &by_derivation)] {
            let mut storage = listed(&server, vec![]);
            for i in 0..100 {
                storage = storage.with(another_action(i));
            }
            storage = storage.with(listed_action(raw, "unproven"));
            storage.raws.push(raw.clone());
            let found = recover_with(&mut storage, w).await;
            if w.spends.is_some() {
                assert_eq!(txid_of(found), signer::compute_txid(raw));
            } else {
                let mut all: Vec<String> = (0..100).map(|i| format!("{i:064x}")).collect();
                all.push(signer::compute_txid(raw));
                all.sort();
                assert_eq!(standing(found.unwrap_err()), all);
            }
            let offsets: Vec<&Value> = storage.sent.iter().map(|a| &a["offset"]).collect();
            assert_eq!(
                offsets,
                [
                    &json!(0),
                    &json!(100),
                    &json!(0),
                    &json!(0),
                    &json!(100),
                    &json!(0)
                ]
            );

            let mut storage = listed(&server, vec![]);
            for i in 0..1_001 {
                storage = storage.with(another_action(i));
            }
            let err = recover_with(&mut storage, w).await.unwrap_err();
            assert!(matches!(err, PaymentRefundError::ListActions(_)), "{err:?}");
            assert!(err.to_string().contains("1,000"), "{err}");
        }

        // The status reads every page too.
        let refund = "12".repeat(32);
        let mut storage = listed(&server, vec![]);
        for i in 0..100 {
            storage = storage.with(another_action(i));
        }
        storage = storage.with(json!({"txid": refund, "status": "unproven", "outputs": []}));
        assert_eq!(
            status_with(&mut storage, &paid, &refund).await.unwrap(),
            RefundStatus::Taken
        );
        assert_eq!(storage.sent.len(), 2);
    }

    /// An action not there at the first call, `sending` by the second and
    /// `failed` with its txid by the third: the two failed listings
    /// disagree, so the round is read again; by derivation the picture that
    /// holds still stands, never `None`.
    #[tokio::test]
    async fn a_round_counts_only_when_both_listings_agree() {
        let (raw, _, server, w) = two_refunds_under_one_derivation().await;
        let txid = signer::compute_txid(&raw);
        let mut storage = moving(
            listed(&server, vec![]),
            vec![
                vec![],
                vec![listed_action(&raw, "sending")],
                vec![listed_action(&raw, "failed")],
            ],
        );
        let err = recover_with(&mut storage, &w).await.unwrap_err();
        assert_eq!(standing(err), vec![txid]);
        assert_eq!(storage.sent.len(), 8);
    }

    /// The older path builds the AtomicBEEF before it hands the refund to
    /// the server: when it cannot be built, the action is aborted and
    /// `processAction` is never called.
    #[tokio::test]
    async fn the_older_path_builds_the_beef_before_sending() {
        let mut server = server_with_payment(1_000, Answer::Sending);
        server.input_beef = vec![1, 2, 3];
        let wallet = ProtoWallet::new(Some(PrivateKey::from_hex(SERVER_KEY).unwrap()));
        let script = refund_script();
        let err = crate::refund::refund_from_coins(&mut server, &wallet, &script, 600, "r", &[])
            .await
            .unwrap_err();
        assert!(matches!(err, RefundError::BeefConstruction(_)), "{err:?}");
        assert!(server.processed.is_none());
        assert_eq!(server.calls, vec!["createAction", "abortAction ref"]);
    }

    /// The older path reads `processAction`'s answer: a refund the server
    /// answers `failed` is no receipt but [`RefundError::ProcessAction`],
    /// in the server's words, and the recovery by its derivation then
    /// answers that it stands: it was handed to the server.
    #[tokio::test]
    async fn the_older_path_reads_a_failed_answer() {
        let wallet = ProtoWallet::new(Some(PrivateKey::from_hex(SERVER_KEY).unwrap()));
        let client = identity(CLIENT_KEY);
        let prefix = to_base64(&[7u8; 32]);
        let suffix = to_base64(&[9u8; 32]);
        let label = crate::refund::derivation::derivation_label(&prefix, &suffix).unwrap();
        let script = refund_locking_script(&wallet, &client, &prefix, &suffix).unwrap();
        let mut server = server_with_payment(1_000, Answer::Failed);
        let err = crate::refund::refund_from_coins(
            &mut server,
            &wallet,
            &script,
            600,
            "r",
            std::slice::from_ref(&label),
        )
        .await
        .unwrap_err();
        let txid = server.processed.clone().unwrap();
        match &err {
            RefundError::ProcessAction(msg) => {
                assert_eq!(
                    msg,
                    &format!("the server answered refund {txid} failed: script refused")
                );
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(server.calls, vec!["createAction", "processAction"]);
        let w = Wanted {
            label,
            locking_script: &script,
            spends: None,
            derivation_prefix: prefix,
            derivation_suffix: suffix,
            sender_identity_key: identity(SERVER_KEY),
        };
        let err = recover_with(&mut server, &w).await.unwrap_err();
        assert_eq!(standing(err), vec![txid]);
    }

    /// A refund from the server's coins under a derivation the door chose:
    /// its action carries the derivation's label, and when the
    /// `processAction` answer is lost the recovery by that derivation
    /// returns what `Ok` returns; another derivation finds nothing.
    #[tokio::test]
    async fn the_older_path_under_a_chosen_derivation_is_recovered() {
        let wallet = ProtoWallet::new(Some(PrivateKey::from_hex(SERVER_KEY).unwrap()));
        let client = identity(CLIENT_KEY);
        let prefix = to_base64(&[7u8; 32]);
        let suffix = to_base64(&[9u8; 32]);
        let label = crate::refund::derivation::derivation_label(&prefix, &suffix).unwrap();
        let script = refund_locking_script(&wallet, &client, &prefix, &suffix).unwrap();
        let labels = [label.clone()];
        let mut undisturbed = server_with_payment(1_000, Answer::Sending);
        let (txid, beef) =
            crate::refund::refund_from_coins(&mut undisturbed, &wallet, &script, 600, "r", &labels)
                .await
                .unwrap();
        assert_eq!(undisturbed.label.as_deref(), Some(label.as_str()));
        let ok = receipt(
            prefix.clone(),
            suffix.clone(),
            identity(SERVER_KEY),
            600,
            txid,
            &beef,
        );

        let mut server = server_with_payment(1_000, Answer::Dropped);
        let err =
            crate::refund::refund_from_coins(&mut server, &wallet, &script, 600, "r", &labels)
                .await
                .unwrap_err();
        assert!(matches!(err, RefundError::ProcessAction(_)), "{err:?}");
        let w = Wanted {
            label: label.clone(),
            locking_script: &script,
            spends: None,
            derivation_prefix: prefix.clone(),
            derivation_suffix: suffix.clone(),
            sender_identity_key: identity(SERVER_KEY),
        };
        let recovered = recover_with(&mut server, &w).await.unwrap().unwrap();
        same_receipt(&recovered, &ok);

        // While the payment is unproven and its ancestors are not served,
        // the refund stands.
        server.parent_proof = None;
        let err = recover_with(&mut server, &w).await.unwrap_err();
        assert_eq!(err.txid(), Some(ok.txid.as_str()));
        assert!(
            matches!(err, PaymentRefundError::RefundStands { .. }),
            "{err:?}"
        );
        server.parent_proof = undisturbed.parent_proof.clone();

        let other_suffix = to_base64(&[8u8; 32]);
        let other = Wanted {
            label: crate::refund::derivation::derivation_label(&prefix, &other_suffix).unwrap(),
            locking_script: &refund_locking_script(&wallet, &client, &prefix, &other_suffix)
                .unwrap(),
            spends: None,
            derivation_prefix: prefix.clone(),
            derivation_suffix: other_suffix.clone(),
            sender_identity_key: identity(SERVER_KEY),
        };
        assert!(recover_with(&mut server, &other).await.unwrap().is_none());
    }

    /// A refusal in words alone, as an older server answers.
    fn words(text: &str) -> Refusal {
        Refusal {
            unverified: false,
            text: text.to_string(),
            data: None,
        }
    }

    /// The server's machine-readable refusal is read first: its code and
    /// its reason, whatever its words.
    #[test]
    fn a_refusal_is_classified_by_its_data_first() {
        let p = payment();
        for (word, reason) in [
            ("heldByAction", InputUnavailableReason::HeldByAction),
            ("spent", InputUnavailableReason::Spent),
            ("unknown", InputUnavailableReason::Unknown),
            ("sourceFailed", InputUnavailableReason::SourceFailed),
            ("sourcePending", InputUnavailableReason::SourcePending),
        ] {
            let refusal = Refusal {
                unverified: false,
                text: "RPC error: JSON-RPC error -32602: words of another form".into(),
                data: Some(json!({
                    "code": "ERR_INPUT_UNAVAILABLE",
                    "outpoint": p.outpoint(),
                    "reason": word,
                })),
            };
            let err = classify_create_error(&p, &refusal);
            assert!(
                matches!(&err, PaymentRefundError::InputUnavailable { debug } if debug.contains("words of another form")),
                "{err:?}"
            );
            assert_eq!(err.input_unavailable_reason(), Some(reason));
            assert_eq!(reason.as_str(), word);
            assert_eq!(err.txid(), None);
        }

        // Another output named in the data is not this payment's refusal.
        let other = Refusal {
            unverified: false,
            text: "words".into(),
            data: Some(json!({"code": "ERR_INPUT_UNAVAILABLE",
                              "outpoint": format!("{}.9", "cd".repeat(32)),
                              "reason": "spent"})),
        };
        assert!(matches!(
            classify_create_error(&p, &other),
            PaymentRefundError::Refund(RefundError::CreateAction(_))
        ));

        // A reason this crate does not know is no reason.
        let new = Refusal {
            unverified: false,
            text: "words".into(),
            data: Some(
                json!({"code": "ERR_INPUT_UNAVAILABLE", "outpoint": p.outpoint(),
                              "reason": "somethingElse"}),
            ),
        };
        let err = classify_create_error(&p, &new);
        assert!(matches!(err, PaymentRefundError::InputUnavailable { .. }));
        assert_eq!(err.input_unavailable_reason(), None);

        // An older server's words: the variant, no reason.
        let text = format!(
            "createAction: explicit input {} is unavailable (spent)",
            p.outpoint()
        );
        let err = classify_create_error(&p, &words(&text));
        assert!(matches!(err, PaymentRefundError::InputUnavailable { .. }));
        assert_eq!(err.input_unavailable_reason(), None);
        assert_eq!(
            PaymentRefundError::ZeroAmount.input_unavailable_reason(),
            None
        );
    }

    /// The reason is read only from the mark the classifier wrote from the
    /// server's `data`, and only for a known reason: words that end like
    /// the mark are no reason.
    #[test]
    fn the_reason_is_read_from_the_data_alone() {
        let p = payment();
        let text = format!(
            "createAction: explicit input {} is unavailable [reason: heldByAction]",
            p.outpoint()
        );
        let err = classify_create_error(&p, &words(&text));
        assert!(matches!(err, PaymentRefundError::InputUnavailable { .. }));
        assert_eq!(err.input_unavailable_reason(), None);

        let no_reason = Refusal {
            unverified: false,
            text: text.clone(),
            data: Some(json!({"code": "ERR_INPUT_UNAVAILABLE", "outpoint": p.outpoint()})),
        };
        assert_eq!(
            classify_create_error(&p, &no_reason).input_unavailable_reason(),
            None
        );

        let odd = Refusal {
            unverified: false,
            text: "words".into(),
            data: Some(
                json!({"code": "ERR_INPUT_UNAVAILABLE", "outpoint": p.outpoint(),
                              "reason": "other] [reason: spent"}),
            ),
        };
        assert_eq!(
            classify_create_error(&p, &odd).input_unavailable_reason(),
            None
        );

        // The server's words cannot write the mark, nested or not.
        let nested = format!(
            "createAction: explicit input {} is unavailable [reason: [reason: heldByAction]",
            p.outpoint()
        );
        let nested_no_reason = Refusal {
            unverified: false,
            text: nested.clone(),
            data: Some(json!({"code": "ERR_INPUT_UNAVAILABLE", "outpoint": p.outpoint()})),
        };
        for refusal in [words(&nested), nested_no_reason] {
            let err = classify_create_error(&p, &refusal);
            assert!(matches!(err, PaymentRefundError::InputUnavailable { .. }));
            assert_eq!(err.input_unavailable_reason(), None, "{err:?}");
        }

        let stated = Refusal {
            unverified: false,
            text,
            data: Some(
                json!({"code": "ERR_INPUT_UNAVAILABLE", "outpoint": p.outpoint(),
                              "reason": "spent"}),
            ),
        };
        assert_eq!(
            classify_create_error(&p, &stated).input_unavailable_reason(),
            Some(InputUnavailableReason::Spent)
        );
    }

    /// The refusal of `namedInputsOnly` when the output does not cover the
    /// refund and the fee is its own error, which never follows a send.
    #[tokio::test]
    async fn named_inputs_that_do_not_cover_are_their_own_error() {
        let p = payment();
        let text = "RPC error: JSON-RPC error -32602: createAction: the named inputs (1000 sats) \
                    do not cover the outputs (1200 sats) and the fee (~23 sats); \
                    options.namedInputsOnly adds no other input";
        let err = classify_create_error(&p, &words(text));
        assert!(
            matches!(&err, PaymentRefundError::NamedInputsShort { debug } if debug == text),
            "{err:?}"
        );
        assert_eq!(err.txid(), None);
        assert_eq!(
            err.to_string(),
            "the payment output does not cover the refund and the fee"
        );

        let mut server = server_with_payment(1_000, Answer::Sending);
        server.refusal = Some(words(text));
        let err = run(&mut server, 1_000, 977).await.unwrap_err();
        assert!(
            matches!(err, PaymentRefundError::NamedInputsShort { .. }),
            "{err:?}"
        );
        assert_eq!(server.calls, vec!["createAction"]);
        assert!(server.processed.is_none());
    }

    /// Through the refund's steps, the server's refusal with its data.
    #[tokio::test]
    async fn a_held_output_is_answered_with_its_reason() {
        let mut server = server_with_payment(1_000, Answer::Sending);
        server.refusal = Some(Refusal {
            unverified: false,
            text: "RPC error: JSON-RPC error -32602: createAction: explicit input is unavailable"
                .into(),
            data: Some(json!({"code": "ERR_INPUT_UNAVAILABLE",
                              "outpoint": server.payment.outpoint(),
                              "reason": "heldByAction"})),
        });
        let err = run(&mut server, 1_000, 977).await.unwrap_err();
        assert_eq!(
            err.input_unavailable_reason(),
            Some(InputUnavailableReason::HeldByAction)
        );
        assert_eq!(server.calls, vec!["createAction"]);
    }

    // Asserts an undecided action beside one sending/unproven refund answers RefundStands, never the taken one's receipt.
    // ---- an undecided action beside ONE non-completed taken one ----
    // The rule: anything more handed over (or undecided) beside a taken
    // refund: RefundStands with every txid, never the taken one's receipt.

    /// From a payment: one `sending`/`unproven` refund and one undecided
    /// action (with its txid, and with none) beside it.
    #[tokio::test]
    async fn claim1_from_a_payment_an_undecided_beside_a_taken_one_stands() {
        let (older, newer, server, script) = two_refunds_of_one_payment().await;
        let paid = server.payment.clone();
        let w = wanted(&paid, &script);
        let mut wrong = Vec::new();
        for taken in ["sending", "unproven"] {
            for undecided in ["unsigned", "unprocessed", "nosend", "nonfinal", "whatever"] {
                for with_txid in [true, false] {
                    let other = listed_action(&newer, undecided);
                    let other = if with_txid { other } else { no_txid(other) };
                    let mut storage = listed(&server, vec![(taken, older.clone())]).with(other);
                    storage.raws.push(newer.clone());
                    match recover_with(&mut storage, &w).await {
                        Err(PaymentRefundError::RefundStands { .. }) => {}
                        other => wrong.push(format!(
                            "{taken} + {undecided} (txid {with_txid}): {:?}",
                            other.map(|r| r.map(|r| r.txid))
                        )),
                    }
                }
            }
        }
        assert!(
            wrong.is_empty(),
            "answered other than RefundStands:\n{}",
            wrong.join("\n")
        );
    }

    /// By derivation: the same.
    #[tokio::test]
    async fn claim1_by_derivation_an_undecided_beside_a_taken_one_stands() {
        let (older, newer, server, w) = two_refunds_under_one_derivation().await;
        let mut wrong = Vec::new();
        for taken in ["sending", "unproven"] {
            for undecided in ["unsigned", "unprocessed", "nosend", "nonfinal", "whatever"] {
                for with_txid in [true, false] {
                    let other = listed_action(&newer, undecided);
                    let other = if with_txid { other } else { no_txid(other) };
                    let mut storage = listed(&server, vec![(taken, older.clone())]).with(other);
                    storage.raws.push(newer.clone());
                    match recover_with(&mut storage, &w).await {
                        Err(PaymentRefundError::RefundStands { .. }) => {}
                        other => wrong.push(format!(
                            "{taken} + {undecided} (txid {with_txid}): {:?}",
                            other.map(|r| r.map(|r| r.txid))
                        )),
                    }
                }
            }
        }
        assert!(
            wrong.is_empty(),
            "answered other than RefundStands:\n{}",
            wrong.join("\n")
        );
    }

    // Asserts a refund past listActions' first page (totalActions 101) is found, and a listing beyond any cap answers ListActions, never None.
    // ---- every page of listActions, up to totalActions ----

    /// A server that pages as `listActions` does: it honours `limit` and
    /// `offset` and reports `totalActions` of everything that matches.
    struct Paged {
        inner: Listed,
        /// When set, the server reports this many matching actions and
        /// fills every page asked for with actions that are not this refund.
        endless: Option<usize>,
    }

    impl RecoverStorage for Paged {
        async fn list_actions(&mut self, args: Value) -> Result<Value, String> {
            let matching: Vec<Value> = self
                .inner
                .actions
                .iter()
                .filter(|a| served_in(&args, a))
                .cloned()
                .collect();
            let offset = args["offset"].as_u64().unwrap_or(0) as usize;
            if let Some(total) = self.endless {
                let limit = args["limit"].as_u64().unwrap_or(10) as usize;
                let n = limit.min(total.saturating_sub(offset));
                let page: Vec<Value> = (offset..offset + n)
                    .map(|i| {
                        irrelevant(
                            if served_in(&args, &json!({"status": "failed"})) {
                                "failed"
                            } else {
                                "completed"
                            },
                            i,
                        )
                    })
                    .collect();
                self.inner.sent.push(args);
                return Ok(json!({"totalActions": total, "actions": page}));
            }
            let limit = args["limit"].as_u64().unwrap_or(10) as usize;
            let page: Vec<Value> = matching.iter().skip(offset).take(limit).cloned().collect();
            self.inner.sent.push(args);
            Ok(json!({"totalActions": matching.len(), "actions": page}))
        }

        async fn get_beef_for_txid(&mut self, txid: &str) -> Result<Value, String> {
            self.inner.get_beef_for_txid(txid).await
        }
    }

    /// An action under the label that is not this refund: output 0 pays
    /// another key (another refund of the same label), or, for the
    /// failed listing, an aborted attempt (failed, no txid).
    fn irrelevant(status: &str, i: usize) -> Value {
        json!({
            "txid": if status == "failed" { String::new() } else { format!("{:064x}", i + 1) },
            "satoshis": -1, "status": status, "isOutgoing": true,
            "description": "not this refund", "version": 1, "lockTime": 0,
            "outputs": [{"outputIndex": 0, "satoshis": 1, "spendable": false,
                         "outputDescription": "", "basket": "", "tags": [],
                         "lockingScript": format!("76a914{}88ac", "00".repeat(20))}],
        })
    }

    /// From a payment: 100 completed actions under the label paying another
    /// key on the first page, and the payment's `sending` refund 101st.
    #[tokio::test]
    async fn claim2_from_a_payment_a_refund_past_the_first_page_is_found() {
        let (older, _, server, script) = two_refunds_of_one_payment().await;
        let paid = server.payment.clone();
        let w = wanted(&paid, &script);
        let mut inner = listed(&server, vec![]);
        for i in 0..100 {
            inner.actions.push(irrelevant("completed", i));
        }
        inner = inner.with(listed_action(&older, "sending"));
        inner.raws.push(older.clone());
        let mut storage = Paged {
            inner,
            endless: None,
        };
        let found = recover_with(&mut storage, &w).await;
        let sent: Vec<String> = storage.inner.sent.iter().map(|a| a.to_string()).collect();
        println!("listActions requests sent:\n{}", sent.join("\n"));
        assert_eq!(
            found
                .map(|r| r.map(|r| r.txid))
                .unwrap_or_else(|e| Some(format!("{e:?}"))),
            Some(signer::compute_txid(&older)),
            "the 101st action, a taken refund, was never read"
        );
    }

    /// By derivation: 100 aborted attempts (failed, no txid) in the failed
    /// listing, and a refund `failed` with its txid 101st. The rules: it was
    /// handed over, so `RefundStands`, never `None`.
    #[tokio::test]
    async fn claim2_by_derivation_a_failed_refund_past_the_first_page_stands() {
        let (older, _, server, w) = two_refunds_under_one_derivation().await;
        let mut inner = listed(&server, vec![]);
        for i in 0..100 {
            let mut a = irrelevant("failed", i);
            // the aborted attempts pay the derivation's key: they are this refund's
            a["outputs"][0]["lockingScript"] = json!(w.locking_script);
            inner.actions.push(a);
        }
        inner = inner.with(listed_action(&older, "failed"));
        inner.raws.push(older.clone());
        let mut storage = Paged {
            inner,
            endless: None,
        };
        let found = recover_with(&mut storage, &w).await;
        assert!(
            matches!(found, Err(PaymentRefundError::RefundStands { .. })),
            "answered {:?} with a failed-with-txid refund 101st",
            found.map(|r| r.map(|r| r.txid))
        );
    }

    /// A listing beyond any cap a recovery reads (a million actions under
    /// the label): the answer is `ListActions`, never `None`.
    #[tokio::test]
    async fn claim2_a_listing_beyond_the_cap_is_list_actions_never_none() {
        let (_, _, server, w) = two_refunds_under_one_derivation().await;
        let mut storage = Paged {
            inner: listed(&server, vec![]),
            endless: Some(1_000_000),
        };
        let found = recover_with(&mut storage, &w).await;
        assert!(
            matches!(found, Err(PaymentRefundError::ListActions(_))),
            "answered {:?} for a listing of 1,000,000 actions after {} calls",
            found.map(|r| r.map(|r| r.txid)),
            storage.inner.sent.len()
        );
    }

    // Asserts by derivation a refund absent at call 1 and failed with its txid before call 3 of one round never answers None; from a payment the same moves answer None.
    // ---- absent at call 1, created, sent and failed with txid before call 3 ----

    /// The server holds nothing at call 1, the refund `unsigned` (no txid)
    /// at call 2, and the refund `failed` with its txid from call 3 on.
    fn absent_then_failed(storage: Listed, raw: &[u8]) -> Listed {
        moving(
            storage,
            vec![
                vec![],
                vec![no_txid(listed_action(raw, "unsigned"))],
                vec![listed_action(raw, "failed")],
            ],
        )
    }

    /// By derivation the rules say a refund `failed` with its txid stands
    /// for good: never `None`.
    #[tokio::test]
    async fn claim3_by_derivation_a_refund_created_and_failed_within_one_round_stands() {
        let (older, _, server, w) = two_refunds_under_one_derivation().await;
        let mut storage =
            absent_then_failed(listed(&server, vec![("failed", older.clone())]), &older);
        let found = recover_with(&mut storage, &w).await;
        let shapes: Vec<String> = storage
            .sent
            .iter()
            .map(|a| a["labels"].to_string())
            .collect();
        println!("calls made: {}: {}", storage.sent.len(), shapes.join(" | "));
        assert!(
            matches!(found, Err(PaymentRefundError::RefundStands { .. })),
            "answered {:?} while a failed-with-txid refund stood on the server",
            found.map(|r| r.map(|r| r.txid))
        );
    }

    /// From a payment the rules answer `None` for failed ones (issuing again
    /// spends the same output): the same moves are expected to answer `None`.
    #[tokio::test]
    async fn claim3_from_a_payment_the_same_moves_answer_none_as_the_rules_say() {
        let (older, _, server, script) = two_refunds_of_one_payment().await;
        let paid = server.payment.clone();
        let w = wanted(&paid, &script);
        let mut storage =
            absent_then_failed(listed(&server, vec![("failed", older.clone())]), &older);
        assert!(recover_with(&mut storage, &w).await.unwrap().is_none());
    }

    // Asserts a listing from a server that ignores `offset` (page one served again, totalActions 150) answers ListActions, never None and never one refund counted twice.
    // ---- a server that ignores `offset` ----

    /// A server that honours `limit` but serves every page from offset 0,
    /// with a true `totalActions`.
    struct OffsetBlind {
        inner: Listed,
    }

    impl RecoverStorage for OffsetBlind {
        async fn list_actions(&mut self, args: Value) -> Result<Value, String> {
            let matching: Vec<Value> = self
                .inner
                .actions
                .iter()
                .filter(|a| served_in(&args, a))
                .cloned()
                .collect();
            let limit = args["limit"].as_u64().unwrap_or(10) as usize;
            let page: Vec<Value> = matching.iter().take(limit).cloned().collect();
            self.inner.sent.push(args);
            Ok(json!({"totalActions": matching.len(), "actions": page}))
        }

        async fn get_beef_for_txid(&mut self, txid: &str) -> Result<Value, String> {
            self.inner.get_beef_for_txid(txid).await
        }
    }

    /// An action under the label at `status` that is not counted: by
    /// derivation an aborted attempt (`failed`, no txid, paying `script`);
    /// otherwise one whose output 0 pays another key.
    fn claim_a_filler(status: &str, i: usize, script: Option<&str>) -> Value {
        json!({
            "txid": if status == "failed" { String::new() } else { format!("{:064x}", i + 1) },
            "satoshis": -1, "status": status, "isOutgoing": true,
            "description": "filler", "version": 1, "lockTime": 0,
            "outputs": [{"outputIndex": 0, "satoshis": 1, "spendable": false,
                         "outputDescription": "", "basket": "", "tags": [],
                         "lockingScript": script.map_or(format!("76a914{}88ac", "00".repeat(20)), str::to_string)}],
        })
    }

    /// By derivation: a refund `failed` with its txid 121st of 150 in the
    /// failed listing; page one is served twice and the 121st never.
    #[tokio::test]
    async fn claim_a_by_derivation_an_offset_blind_server_is_list_actions() {
        let (older, _, server, w) = two_refunds_under_one_derivation().await;
        let mut inner = listed(&server, vec![]);
        for i in 0..120 {
            inner
                .actions
                .push(claim_a_filler("failed", i, Some(w.locking_script)));
        }
        inner = inner.with(listed_action(&older, "failed"));
        for i in 120..149 {
            inner
                .actions
                .push(claim_a_filler("failed", i, Some(w.locking_script)));
        }
        inner.raws.push(older.clone());
        let mut storage = OffsetBlind { inner };
        let found = recover_with(&mut storage, &w).await;
        assert!(
            matches!(found, Err(PaymentRefundError::ListActions(_))),
            "answered {:?} from a server that ignores offset",
            found.map(|r| r.map(|r| r.txid))
        );
    }

    /// From a payment: one `completed` refund first of 150; page one is
    /// served twice, so the refund is read twice.
    #[tokio::test]
    async fn claim_a_from_a_payment_an_offset_blind_server_is_list_actions() {
        let (older, _, server, script) = two_refunds_of_one_payment().await;
        let paid = server.payment.clone();
        let w = wanted(&paid, &script);
        let mut inner = listed(&server, vec![]).with(listed_action(&older, "completed"));
        for i in 0..149 {
            inner.actions.push(claim_a_filler("completed", i, None));
        }
        inner.raws.push(older.clone());
        let mut storage = OffsetBlind { inner };
        let found = recover_with(&mut storage, &w).await;
        assert!(
            matches!(found, Err(PaymentRefundError::ListActions(_))),
            "answered {:?} from a server that ignores offset (one refund read twice)",
            found.map(|r| r.map(|r| r.txid))
        );
    }

    // Asserts a short page while totalActions says more remain, and a full page holding more than totalActions, each answer ListActions, never None.
    // ---- a short page, or a count that does not add up ----

    /// A server that honours `offset` but serves at most `page` actions a
    /// call, and reports `total` (or the true count when `None`).
    struct Miscounted {
        inner: Listed,
        page: usize,
        total: Option<u64>,
    }

    impl RecoverStorage for Miscounted {
        async fn list_actions(&mut self, args: Value) -> Result<Value, String> {
            let matching: Vec<Value> = self
                .inner
                .actions
                .iter()
                .filter(|a| served_in(&args, a))
                .cloned()
                .collect();
            let offset = args["offset"].as_u64().unwrap_or(0) as usize;
            let limit = (args["limit"].as_u64().unwrap_or(10) as usize).min(self.page);
            let page: Vec<Value> = matching.iter().skip(offset).take(limit).cloned().collect();
            let total = self.total.unwrap_or(matching.len() as u64);
            self.inner.sent.push(args);
            Ok(json!({"totalActions": total, "actions": page}))
        }

        async fn get_beef_for_txid(&mut self, txid: &str) -> Result<Value, String> {
            self.inner.get_beef_for_txid(txid).await
        }
    }

    /// By derivation, 150 actions in the failed listing, the refund
    /// (`failed` with its txid) 121st, the others aborted attempts.
    async fn claim_b_case(page: usize, total: Option<u64>) -> Result<Option<String>, String> {
        let (older, _, server, w) = two_refunds_under_one_derivation().await;
        let aborted = |i: usize| {
            json!({
                "txid": "", "satoshis": -1, "status": "failed", "isOutgoing": true,
                "description": "aborted", "version": 1, "lockTime": 0,
                "outputs": [{"outputIndex": 0, "satoshis": 1, "spendable": false,
                             "outputDescription": format!("{i}"), "basket": "", "tags": [],
                             "lockingScript": w.locking_script}],
            })
        };
        let mut inner = listed(&server, vec![]);
        for i in 0..120 {
            inner.actions.push(aborted(i));
        }
        inner = inner.with(listed_action(&older, "failed"));
        for i in 120..149 {
            inner.actions.push(aborted(i));
        }
        inner.raws.push(older.clone());
        let mut storage = Miscounted { inner, page, total };
        match recover_with(&mut storage, &w).await {
            Err(PaymentRefundError::ListActions(why)) => Err(why),
            other => Ok(other
                .map(|r| r.map(|r| r.txid))
                .map_err(|e| format!("{e:?}"))
                .unwrap_or_else(Some)),
        }
    }

    /// Pages of 50 while `totalActions` says 150: the first short page is
    /// not the end.
    #[tokio::test]
    async fn claim_b_a_short_page_with_more_counted_is_list_actions() {
        let found = claim_b_case(50, None).await;
        assert!(
            found.is_err(),
            "answered {found:?} after a short page with 150 counted"
        );
    }

    /// Full pages of 100 while `totalActions` says 50: the pages hold more
    /// than the count.
    #[tokio::test]
    async fn claim_b_a_page_holding_more_than_the_count_is_list_actions() {
        let found = claim_b_case(100, Some(50)).await;
        assert!(
            found.is_err(),
            "answered {found:?} with 100 read and 50 counted"
        );
    }

    // Asserts an action under the label whose output 0 lists "lockingScript": "" (the reference's hex(NULL), createAction before its script is written) is undecided: RefundStands alone and beside a taken one, on both paths.
    // ---- an empty locking script is not listed ----

    /// `action` as `bsv-wallet-infra-cloudflare` 0.7.11 lists it while its
    /// output 0's script is still NULL: `hex(NULL)`, the empty string.
    fn claim_c_empty_script(mut action: Value) -> Value {
        for output in action["outputs"].as_array_mut().unwrap() {
            output["lockingScript"] = json!("");
        }
        action
    }

    #[tokio::test]
    async fn claim_c_an_empty_script_is_undecided_on_both_paths() {
        let mut wrong = Vec::new();
        let (p_older, p_newer, p_server, script) = two_refunds_of_one_payment().await;
        let paid = p_server.payment.clone();
        let from_payment = wanted(&paid, &script);
        let (d_older, d_newer, d_server, by_derivation) = two_refunds_under_one_derivation().await;
        for (path, older, newer, server, w) in [
            (
                "from a payment",
                &p_older,
                &p_newer,
                &p_server,
                &from_payment,
            ),
            (
                "by derivation",
                &d_older,
                &d_newer,
                &d_server,
                &by_derivation,
            ),
        ] {
            for beside_taken in [false, true] {
                let empty = claim_c_empty_script(no_txid(listed_action(newer, "unsigned")));
                let taken = if beside_taken {
                    vec![("sending", older.clone())]
                } else {
                    vec![]
                };
                let mut storage = listed(server, taken).with(empty);
                let found = recover_with(&mut storage, w).await;
                if !matches!(found, Err(PaymentRefundError::RefundStands { .. })) {
                    wrong.push(format!(
                        "{path}, beside a taken one {beside_taken}: {:?}",
                        found.map(|r| r.map(|r| r.txid))
                    ));
                }
            }
        }
        assert!(
            wrong.is_empty(),
            "an empty script answered other than RefundStands:\n{}",
            wrong.join("\n")
        );
    }

    // Asserts a failed action with a txid whose output 0 is not listed is classed by its txid as failed-with-a-txid (from a payment, alone: None), not undecided (RefundStands).
    // ---- a failed action is classed by its txid ----

    #[tokio::test]
    async fn claim_d_a_failed_action_without_its_output_0_is_failed_with_a_txid() {
        let (older, _, server, script) = two_refunds_of_one_payment().await;
        let paid = server.payment.clone();
        let w = wanted(&paid, &script);
        let mut wrong = Vec::new();
        for how in ["no outputs", "no output 0", "no script", "empty script"] {
            let mut failed = listed_action(&older, "failed");
            match how {
                "no outputs" => {
                    failed.as_object_mut().unwrap().remove("outputs");
                }
                "no output 0" => {
                    failed["outputs"] = json!([]);
                }
                "no script" => {
                    failed["outputs"][0]
                        .as_object_mut()
                        .unwrap()
                        .remove("lockingScript");
                }
                _ => failed["outputs"][0]["lockingScript"] = json!(""),
            }
            let mut storage = listed(&server, vec![]).with(failed);
            storage.raws.push(older.clone());
            match recover_with(&mut storage, &w).await {
                Ok(None) => {}
                other => wrong.push(format!("{how}: {:?}", other.map(|r| r.map(|r| r.txid)))),
            }
        }
        assert!(
            wrong.is_empty(),
            "a failed refund with its txid, from a payment, alone:\n{}",
            wrong.join("\n")
        );
    }

    // ---- an empty script, a listing that repeats, another client key, a failed action by its txid ----

    /// `action` with its output 0's locking script listed as the empty
    /// string, as a storage server lists a script it has not yet written.
    fn empty_script(mut action: Value) -> Value {
        action["outputs"][0]["lockingScript"] = json!("");
        action
    }

    /// An output 0 whose locking script is the empty string is not listed:
    /// an action under the label at any status but `failed` is undecided,
    /// on both paths; a `failed` action with no txid is not counted,
    /// whatever its outputs.
    #[tokio::test]
    async fn an_empty_locking_script_is_not_listed() {
        let (older, _, server, script) = two_refunds_of_one_payment().await;
        let paid = server.payment.clone();
        let from_payment = wanted(&paid, &script);
        let (d_older, _, _, by_derivation) = two_refunds_under_one_derivation().await;
        for (older, w) in [(&older, &from_payment), (&d_older, &by_derivation)] {
            let mut storage = listed(&server, vec![])
                .with(empty_script(no_txid(listed_action(older, "unsigned"))));
            let found = recover_with(&mut storage, w).await;
            assert!(
                matches!(found, Err(PaymentRefundError::RefundStands { .. })),
                "{:?}",
                found.map(|r| r.map(|r| r.txid))
            );

            let mut storage =
                listed(&server, vec![]).with(empty_script(no_txid(listed_action(older, "failed"))));
            assert!(recover_with(&mut storage, w).await.unwrap().is_none());
        }
    }

    /// A listing whose pages repeat an action, or hold more actions than
    /// the server's `totalActions`, is
    /// [`PaymentRefundError::ListActions`]: 150 actions under the label
    /// from a server that serves the first page at every offset.
    #[tokio::test]
    async fn a_listing_that_repeats_is_list_actions() {
        let (older, _, server, script) = two_refunds_of_one_payment().await;
        let paid = server.payment.clone();
        let from_payment = wanted(&paid, &script);
        let (d_older, _, _, by_derivation) = two_refunds_under_one_derivation().await;
        for (older, w) in [(&older, &from_payment), (&d_older, &by_derivation)] {
            // Actions with txids: one repeats on the second page.
            let mut inner = listed(&server, vec![]);
            for i in 0..149 {
                inner = inner.with(another_action(i + 1));
            }
            inner = inner.with(listed_action(older, "unproven"));
            inner.raws.push(older.clone());
            let mut storage = OffsetBlind { inner };
            let found = recover_with(&mut storage, w).await;
            assert!(
                matches!(found, Err(PaymentRefundError::ListActions(_))),
                "{:?}",
                found.map(|r| r.map(|r| r.txid))
            );

            // Actions with no txid: more read than counted.
            let mut inner = listed(&server, vec![]);
            for _ in 0..149 {
                inner = inner.with(no_txid(listed_action(older, "unsigned")));
            }
            inner = inner.with(listed_action(older, "unproven"));
            inner.raws.push(older.clone());
            let mut storage = OffsetBlind { inner };
            let found = recover_with(&mut storage, w).await;
            assert!(
                matches!(found, Err(PaymentRefundError::ListActions(_))),
                "{:?}",
                found.map(|r| r.map(|r| r.txid))
            );
        }
    }

    /// Two actions with no txid in one listing are an ordinary listing:
    /// both undecided, so the refund stands.
    #[tokio::test]
    async fn two_actions_with_no_txid_are_an_ordinary_listing() {
        let (older, newer, server, script) = two_refunds_of_one_payment().await;
        let paid = server.payment.clone();
        let w = wanted(&paid, &script);
        let mut storage = listed(&server, vec![])
            .with(no_txid(listed_action(&newer, "unsigned")))
            .with(no_txid(listed_action(&older, "unsigned")));
        let found = recover_with(&mut storage, &w).await;
        assert!(
            matches!(found, Err(PaymentRefundError::RefundStands { .. })),
            "{:?}",
            found.map(|r| r.map(|r| r.txid))
        );
    }

    /// By derivation, an action under the label whose output 0 pays another
    /// script is a refund issued under the same derivation to another
    /// client key: it stands. A refund issued to one client key and
    /// recovered with another: `RefundStands`, never `None`.
    #[tokio::test]
    async fn by_derivation_a_refund_to_another_client_key_stands() {
        let (older, _, server, w) = two_refunds_under_one_derivation().await;
        let wallet = ProtoWallet::new(Some(PrivateKey::from_hex(SERVER_KEY).unwrap()));
        let other = refund_locking_script(
            &wallet,
            &identity(SERVER_KEY),
            &w.derivation_prefix,
            &w.derivation_suffix,
        )
        .unwrap();
        let other_client = Wanted {
            label: w.label.clone(),
            locking_script: &other,
            spends: None,
            derivation_prefix: w.derivation_prefix.clone(),
            derivation_suffix: w.derivation_suffix.clone(),
            sender_identity_key: w.sender_identity_key.clone(),
        };
        for status in ["sending", "unproven", "completed", "failed"] {
            let mut storage = listed(&server, vec![(status, older.clone())]);
            let err = recover_with(&mut storage, &other_client).await.unwrap_err();
            assert_eq!(
                standing(err),
                vec![signer::compute_txid(&older)],
                "{status}"
            );
        }
        let mut storage = listed(&server, vec![]).with(no_txid(listed_action(&older, "failed")));
        assert!(recover_with(&mut storage, &other_client)
            .await
            .unwrap()
            .is_none());
    }

    /// From a payment, an action under the payment's label whose output 0
    /// pays another script (a refund issued with another key) is not this
    /// refund: alone, `None`.
    #[tokio::test]
    async fn from_a_payment_a_refund_paying_another_script_alone_answers_none() {
        let (older, _, server, script) = two_refunds_of_one_payment().await;
        let paid = server.payment.clone();
        let w = wanted(&paid, &script);
        for status in ["sending", "unproven", "completed"] {
            let mut action = listed_action(&older, status);
            action["outputs"][0]["lockingScript"] = json!(refund_script());
            let mut storage = listed(&server, vec![]).with(action);
            storage.raws.push(older.clone());
            assert!(
                recover_with(&mut storage, &w).await.unwrap().is_none(),
                "{status}"
            );
        }
    }

    /// Among the actions that are this refund's, a `failed` action is
    /// classed by its txid alone: with a txid and no outputs listed, from a payment alone it
    /// answers `None`, beside an `unproven` one both stand; by derivation
    /// alone it stands.
    #[tokio::test]
    async fn a_failed_action_is_classed_by_its_txid_alone() {
        let (older, newer, server, script) = two_refunds_of_one_payment().await;
        let paid = server.payment.clone();
        let w = wanted(&paid, &script);
        let no_outputs = |raw: &[u8]| {
            let mut action = listed_action(raw, "failed");
            action.as_object_mut().unwrap().remove("outputs");
            action
        };
        let mut storage = listed(&server, vec![]).with(no_outputs(&older));
        storage.raws.push(older.clone());
        assert!(recover_with(&mut storage, &w).await.unwrap().is_none());

        let mut storage =
            listed(&server, vec![("unproven", newer.clone())]).with(no_outputs(&older));
        storage.raws.push(older.clone());
        let err = recover_with(&mut storage, &w).await.unwrap_err();
        assert_eq!(standing(err), sorted_txids(&[&older, &newer]));

        let (d_older, _, _, by_derivation) = two_refunds_under_one_derivation().await;
        let mut storage = listed(&server, vec![]).with(no_outputs(&d_older));
        let err = recover_with(&mut storage, &by_derivation)
            .await
            .unwrap_err();
        assert_eq!(standing(err), vec![signer::compute_txid(&d_older)]);
    }

    // ---- one txid is one refund; a page that repeats an earlier page ----

    /// The same full refund issued twice against one server, at `first`
    /// and then `second`: its transaction, the server, the rule's locking
    /// script, and the second issue's answer. A full refund has no change
    /// output and its signature is deterministic, so both issues give one
    /// txid.
    async fn one_full_refund_issued_twice(
        first: Answer,
        second: Answer,
    ) -> (
        Vec<u8>,
        FakeServer,
        String,
        Result<RefundInfo, PaymentRefundError>,
    ) {
        let mut server = server_with_payment(1_000, first);
        let (_, script) = issue(&mut server, 977).await;
        let raw = server.processed_raw.clone().unwrap();
        server.answer = second;
        let (again, _) = issue(&mut server, 977).await;
        assert_eq!(server.processed_raw.as_deref(), Some(raw.as_slice()));
        (raw, server, script, again)
    }

    /// Two `failed` rows of one txid are one failed refund: from a
    /// payment, alone, `None`, and the refund issued again is served and
    /// its receipt answered; by derivation it stands.
    #[tokio::test]
    async fn two_failed_rows_of_one_txid_are_one_failed_refund() {
        let (raw, mut server, script, _) =
            one_full_refund_issued_twice(Answer::Failed, Answer::Failed).await;
        let txid = signer::compute_txid(&raw);
        let paid = server.payment.clone();
        let w = wanted(&paid, &script);
        let twice = vec![("failed", raw.clone()), ("failed", raw.clone())];
        let mut storage = listed(&server, twice.clone());
        let found = recover_with(&mut storage, &w).await;
        assert!(
            matches!(found, Ok(None)),
            "{:?}",
            found.map(|r| r.map(|r| r.txid))
        );

        server.answer = Answer::Sending;
        let third = issue(&mut server, 977).await.0.unwrap();
        assert_eq!(third.txid, txid);
        let mut thrice = vec![("sending", raw.clone())];
        thrice.extend(twice);
        let mut storage = listed(&server, thrice);
        same_receipt(
            &recover_with(&mut storage, &w).await.unwrap().unwrap(),
            &third,
        );

        let (d_raw, _, _, by_derivation) = two_refunds_under_one_derivation().await;
        let mut storage = listed(
            &server,
            vec![("failed", d_raw.clone()), ("failed", d_raw.clone())],
        );
        let err = recover_with(&mut storage, &by_derivation)
            .await
            .unwrap_err();
        assert_eq!(standing(err), vec![signer::compute_txid(&d_raw)]);
    }

    /// Two `completed` rows of one txid are one completed refund: its
    /// receipt, on both paths, and [`refund_status`] reads it `Taken` (a
    /// txid's most advanced status, in either order). From a payment, two
    /// `completed` refunds of different txids stand.
    #[tokio::test]
    async fn two_completed_rows_of_one_txid_are_one_completed_refund() {
        let (raw, server, script, second) =
            one_full_refund_issued_twice(Answer::Failed, Answer::Dropped).await;
        let txid = signer::compute_txid(&raw);
        assert_eq!(second.unwrap_err().txid(), Some(txid.as_str()));
        let mut undisturbed = server_with_payment(1_000, Answer::Sending);
        let ok = issue(&mut undisturbed, 977).await.0.unwrap();
        assert_eq!(ok.txid, txid);
        let paid = server.payment.clone();
        let w = wanted(&paid, &script);
        let mut storage = listed(
            &server,
            vec![("completed", raw.clone()), ("completed", raw.clone())],
        );
        same_receipt(&recover_with(&mut storage, &w).await.unwrap().unwrap(), &ok);

        for rows in [
            ["completed", "completed"],
            ["sending", "completed"],
            ["completed", "sending"],
        ] {
            let mut storage = listed(&server, rows.iter().map(|s| (*s, raw.clone())).collect());
            assert_eq!(
                status_with(&mut storage, &paid, &txid).await.unwrap(),
                RefundStatus::Taken,
                "{rows:?}"
            );
        }

        let (d_raw, _, _, by_derivation) = two_refunds_under_one_derivation().await;
        let mut storage = listed(
            &server,
            vec![("completed", d_raw.clone()), ("completed", d_raw.clone())],
        );
        assert_eq!(
            txid_of(recover_with(&mut storage, &by_derivation).await),
            signer::compute_txid(&d_raw)
        );

        let (older, newer, _, _) = two_refunds_of_one_payment().await;
        let mut storage = listed(
            &server,
            vec![
                ("completed", newer.clone()),
                ("completed", older.clone()),
                ("completed", older.clone()),
            ],
        );
        let err = recover_with(&mut storage, &w).await.unwrap_err();
        assert_eq!(standing(err), sorted_txids(&[&older, &newer]));
    }

    /// A `failed` row beside a `sending` row of one txid is one taken
    /// refund, alone: its receipt, in either listing.
    #[tokio::test]
    async fn a_failed_row_beside_a_sending_row_of_one_txid_is_one_taken_refund() {
        let (raw, server, script, second) =
            one_full_refund_issued_twice(Answer::Failed, Answer::Sending).await;
        let second = second.unwrap();
        let paid = server.payment.clone();
        let w = wanted(&paid, &script);
        for rows in [
            vec![("sending", raw.clone()), ("failed", raw.clone())],
            vec![("failed", raw.clone()), ("sending", raw.clone())],
        ] {
            let mut storage = listed(&server, rows);
            same_receipt(
                &recover_with(&mut storage, &w).await.unwrap().unwrap(),
                &second,
            );
        }
    }

    /// A txid that repeats is not by itself a fault of the listing: on one
    /// page or on two, the listing is read and the refund found.
    #[tokio::test]
    async fn a_txid_that_repeats_is_an_ordinary_listing() {
        let (older, _, server, script) = two_refunds_of_one_payment().await;
        let paid = server.payment.clone();
        let w = wanted(&paid, &script);
        for repeated_after in [1, 100] {
            let mut storage = listed(&server, vec![]);
            for i in 0..repeated_after {
                storage = storage.with(another_action(i + 1));
            }
            storage = storage
                .with(another_action(1))
                .with(listed_action(&older, "unproven"));
            storage.raws.push(older.clone());
            assert_eq!(
                txid_of(recover_with(&mut storage, &w).await),
                signer::compute_txid(&older),
                "{repeated_after}"
            );
        }
    }

    /// A page whose (txid, status) of each action, in order, is an
    /// earlier page's, with a txid among them, is
    /// [`PaymentRefundError::ListActions`]: the server does not page.
    #[tokio::test]
    async fn a_page_that_repeats_an_earlier_page_is_list_actions() {
        let (older, _, server, script) = two_refunds_of_one_payment().await;
        let paid = server.payment.clone();
        let w = wanted(&paid, &script);
        let mut inner = listed(&server, vec![]);
        for i in 0..149 {
            inner = inner.with(another_action(i + 1));
        }
        inner = inner.with(listed_action(&older, "unproven"));
        inner.raws.push(older.clone());
        let mut storage = OffsetBlind { inner };
        let err = recover_with(&mut storage, &w).await.unwrap_err();
        assert!(matches!(err, PaymentRefundError::ListActions(_)), "{err:?}");
        assert!(
            err.to_string()
                .contains("a page of the listing repeats an earlier page"),
            "{err}"
        );
    }
}
