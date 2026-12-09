//! Rebuilding a refund's receipt from what the storage server holds.
//!
//! A refund's derivation is computed before any call
//! ([`super::refund_derivation`], or the door's own for
//! [`super::issue_refund_with_derivation`]), so the receipt a door did not
//! receive can be rebuilt: the server lists the refund's action under its
//! label, and serves its transaction and its ancestors by `getBeefForTxid`.

use super::{signer, PaymentOutpoint, PaymentRefundError, RefundInfo};
use bsv_sdk::primitives::to_base64;
use bsv_sdk::transaction::{Beef, MerklePath, Transaction};
use serde_json::{json, Value};

/// The most transactions a recovery asks `getBeefForTxid` for: the refund
/// and its unproven ancestors.
const MAX_TRANSACTIONS: usize = 64;

/// The statuses of an action the server took from `processAction`: what a
/// refund's `Ok` was answered for, in the order the chain holds them, the
/// least first: a `completed` refund is proven, an `unproven` one taken by
/// a broadcaster, a `sending` one not yet.
const TAKEN: [&str; 3] = ["sending", "unproven", "completed"];

/// The read calls a recovery makes, after the session.
pub(super) trait RecoverStorage {
    async fn list_actions(&mut self, args: Value) -> Result<Value, String>;
    async fn get_beef_for_txid(&mut self, txid: &str) -> Result<Value, String>;
}

/// The refund a recovery looks for.
pub(super) struct Wanted<'a> {
    /// The label its action carries.
    pub(super) label: String,
    /// The locking script of output 0: the client's key under the
    /// derivation.
    pub(super) locking_script: &'a str,
    /// The payment output its transaction spends, for a refund from a
    /// payment.
    pub(super) spends: Option<&'a PaymentOutpoint>,
    pub(super) derivation_prefix: String,
    pub(super) derivation_suffix: String,
    pub(super) sender_identity_key: String,
}

/// The `listActions` arguments of a recovery: the label, with the outputs
/// and their locking scripts.
pub(super) fn list_args(label: &str) -> Value {
    json!({
        "labels": [label],
        "labelQueryMode": "any",
        "includeOutputs": true,
        "includeOutputLockingScripts": true,
        "limit": 100,
    })
}

/// The receipt of the taken refund `wanted` describes, or `None` when the
/// server lists none. Of several taken refunds that pass every check, the
/// one at the best status ([`TAKEN`]); two or more at the best status are
/// [`PaymentRefundError::RefundStands`] with every one's txid. A taken
/// refund whose receipt cannot be assembled now is
/// [`PaymentRefundError::RefundStands`] with its txid.
pub(super) async fn recover_with<S: RecoverStorage>(
    storage: &mut S,
    wanted: &Wanted<'_>,
) -> Result<Option<RefundInfo>, PaymentRefundError> {
    let list = storage
        .list_actions(list_args(&wanted.label))
        .await
        .map_err(PaymentRefundError::ListActions)?;
    let actions = list
        .get("actions")
        .and_then(Value::as_array)
        .ok_or_else(|| PaymentRefundError::ListActions("no actions list".into()))?;
    let mut found = Vec::new();
    for action in actions {
        let Some((txid, satoshis, rank)) = taken_refund(action, wanted.locking_script) else {
            continue;
        };
        let (raw, proof) = match served(storage, txid).await {
            Ok(Some(served)) => served,
            Ok(None) => return Err(stands(txid, "the server serves no transaction")),
            Err(why) => return Err(stands(txid, &why)),
        };
        if spends_and_pays(&raw, satoshis, wanted) {
            found.push((txid, satoshis, rank, raw, proof));
        }
    }
    let Some(best) = found.iter().map(|f| f.2).max() else {
        return Ok(None);
    };
    found.retain(|f| f.2 == best);
    if found.len() > 1 {
        return Err(PaymentRefundError::RefundStands {
            txids: found.iter().map(|f| f.0.to_ascii_lowercase()).collect(),
            debug: format!(
                "{} taken refunds stand as {}; which one the chain takes is not yet decided",
                found.len(),
                TAKEN[best]
            ),
        });
    }
    let (txid, satoshis, _, raw, proof) = found.remove(0);
    let beef = atomic_beef(storage, txid, raw, proof).await?;
    Ok(Some(RefundInfo {
        transaction: to_base64(&beef),
        derivation_prefix: wanted.derivation_prefix.clone(),
        derivation_suffix: wanted.derivation_suffix.clone(),
        sender_identity_key: wanted.sender_identity_key.clone(),
        satoshis,
        txid: txid.to_ascii_lowercase(),
    }))
}

/// The txid, output 0's satoshis and the status's rank in [`TAKEN`] of a
/// listed action the server took, whose output 0 pays `locking_script`.
fn taken_refund<'a>(action: &'a Value, locking_script: &str) -> Option<(&'a str, u64, usize)> {
    let status = action.get("status").and_then(Value::as_str)?;
    let rank = TAKEN.iter().position(|t| *t == status)?;
    let txid = action.get("txid").and_then(Value::as_str)?;
    if txid.len() != 64 || !txid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let first = action
        .get("outputs")
        .and_then(Value::as_array)?
        .iter()
        .find(|o| o.get("outputIndex").and_then(Value::as_u64) == Some(0))?;
    let script = first.get("lockingScript").and_then(Value::as_str)?;
    if !script.eq_ignore_ascii_case(locking_script) {
        return None;
    }
    Some((txid, first.get("satoshis").and_then(Value::as_u64)?, rank))
}

/// The transaction `txid` as `getBeefForTxid` serves it, and its merkle
/// path when it is proven; `None` when the server does not serve it. The
/// bytes served must hash to `txid`. The error is why it was not read.
async fn served<S: RecoverStorage>(
    storage: &mut S,
    txid: &str,
) -> Result<Option<(Vec<u8>, Option<MerklePath>)>, String> {
    let answer = storage
        .get_beef_for_txid(txid)
        .await
        .map_err(|e| format!("getBeefForTxid {txid}: {e}"))?;
    if answer.is_null() {
        return Ok(None);
    }
    let raw = answer
        .get("rawTx")
        .and_then(Value::as_str)
        .and_then(|h| hex::decode(h).ok())
        .ok_or_else(|| format!("getBeefForTxid {txid} answered no rawTx"))?;
    if !signer::compute_txid(&raw).eq_ignore_ascii_case(txid) {
        return Err(format!("getBeefForTxid {txid} served another transaction"));
    }
    let proof = match answer.get("merklePath").and_then(Value::as_str) {
        Some(h) => {
            Some(MerklePath::from_hex(h).map_err(|e| format!("the merkle path of {txid}: {e}"))?)
        }
        None => None,
    };
    Ok(Some((raw, proof)))
}

/// The refund's transaction spends the payment output (for a refund from a
/// payment) and its output 0 is the listed one.
fn spends_and_pays(raw: &[u8], satoshis: u64, wanted: &Wanted<'_>) -> bool {
    let Ok(tx) = Transaction::from_binary(raw) else {
        return false;
    };
    let pays = tx.outputs().first().is_some_and(|o| {
        o.satoshis == Some(satoshis)
            && hex::encode(o.locking_script.to_binary()).eq_ignore_ascii_case(wanted.locking_script)
    });
    let spends = wanted.spends.is_none_or(|payment| {
        tx.inputs().iter().any(|input| {
            input.source_output_index == payment.vout
                && input
                    .get_source_txid()
                    .is_ok_and(|t| t.to_string().eq_ignore_ascii_case(&payment.txid))
        })
    });
    pays && spends
}

/// The refund `txid` (its bytes `raw`, its merkle path `proof` when it is
/// proven) as AtomicBEEF: each unproven
/// transaction with the transactions its inputs spend, as the server serves
/// them, down to proven ones.
async fn atomic_beef<S: RecoverStorage>(
    storage: &mut S,
    txid: &str,
    raw: Vec<u8>,
    proof: Option<MerklePath>,
) -> Result<Vec<u8>, PaymentRefundError> {
    let mut beef = Beef::new();
    let mut seen = vec![txid.to_ascii_lowercase()];
    let mut pending = vec![(raw, proof)];
    while let Some((raw, proof)) = pending.pop() {
        if proof.is_none() {
            let tx = Transaction::from_binary(&raw)
                .map_err(|e| stands(txid, &format!("a transaction served: {e}")))?;
            for input in tx.inputs() {
                let source = input
                    .get_source_txid()
                    .map_err(|e| stands(txid, &e.to_string()))?
                    .to_string();
                if seen.contains(&source) {
                    continue;
                }
                if seen.len() >= MAX_TRANSACTIONS {
                    return Err(stands(
                        txid,
                        &format!("more than {MAX_TRANSACTIONS} unproven transactions"),
                    ));
                }
                seen.push(source.clone());
                match served(storage, &source)
                    .await
                    .map_err(|why| stands(txid, &why))?
                {
                    Some(next) => pending.push(next),
                    None => {
                        return Err(stands(
                            txid,
                            &format!(
                                "the server does not serve {source}, spent by an unproven \
                                 transaction: call again once the payment is mined"
                            ),
                        ))
                    }
                }
            }
        }
        let bump = proof.map(|p| beef.merge_bump(p));
        beef.merge_raw_tx(raw, bump)
            .map_err(|e| stands(txid, &e.to_string()))?;
    }
    let subject = bsv_sdk::Txid::from_hex(txid).map_err(|e| stands(txid, &e.to_string()))?;
    beef.to_binary_atomic(subject)
        .map_err(|e| stands(txid, &e.to_string()))
}

/// The refund `txid` stands, and its AtomicBEEF could not be built now.
fn stands(txid: &str, why: &str) -> PaymentRefundError {
    PaymentRefundError::RefundStands {
        txids: vec![txid.to_ascii_lowercase()],
        debug: format!("the AtomicBEEF of refund {txid}: {why}"),
    }
}
