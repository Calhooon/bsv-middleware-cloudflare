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
/// refund's `Ok` was answered for. Of them only `completed` (proven)
/// decides between refunds.
const TAKEN: [&str; 3] = ["sending", "unproven", "completed"];

/// The most rounds of four listings a recovery reads before it answers
/// that the listing does not hold still.
const ROUNDS: usize = 3;

/// The actions one `listActions` page asks for.
const PAGE: usize = 100;

/// The most actions a listing under one refund's label reads.
const MOST_ACTIONS: usize = 1_000;

/// The reference's `listActions` label that lists the failed actions
/// (`specOpFailedActions`); the labels named beside it filter as labels
/// do. A storage server lists a `failed` action only under it.
const FAILED_ACTIONS_LABEL_ID: &str =
    "97d4eb1e49215e3374cc2c1939a7c43a55e95c7427bf2d45ed63e3b4e0c88153";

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

/// The two listings of a recovery, with the outputs and their locking
/// scripts: the label alone (every action but a failed one), and the label
/// beside [`FAILED_ACTIONS_LABEL_ID`] (the failed ones). A round reads the
/// first, the second, the first again and the second again, each page by
/// page ([`list`]).
pub(super) fn list_args(label: &str) -> [Value; 2] {
    let each = |labels: Value| {
        json!({
            "labels": labels,
            "labelQueryMode": "any",
            "includeOutputs": true,
            "includeOutputLockingScripts": true,
        })
    };
    [
        each(json!([label])),
        each(json!([FAILED_ACTIONS_LABEL_ID, label])),
    ]
}

/// A listed action the server took, whose output 0 pays the key: its
/// txid, whether it is `completed`, and its transaction as served, or why
/// it cannot be read.
struct Taken<'a> {
    txid: &'a str,
    completed: bool,
    read: Result<(Vec<u8>, Option<MerklePath>, u64), String>,
}

/// The receipt of the refund `wanted` describes, or `None`; the answers
/// hold under the door's contract (the README's Refunds section: a storage
/// server that serves the failed-actions label as
/// `bsv-wallet-infra-cloudflare` 0.7.11 or later does, and a caller that
/// serializes issue and recovery per refund).
///
/// Actions that carry one txid are one refund, at the most advanced
/// status any of them shows ([`one_per_txid`]). This refund's actions
/// (from a payment, those whose output 0 pays the key, or whose output 0
/// or its locking script the listing leaves out or lists as the empty
/// string, and whose transaction spends the payment when its bytes can be
/// read: from a payment an action whose listed output 0 pays another key
/// is not counted at any status; by derivation, every one) are each
/// TAKEN (`sending`, `unproven`, `completed`, with a txid and output 0
/// paying the key), MAY COME BACK (`failed` with a txid, whatever else it
/// lists: it was handed to the server, which may send it after all),
/// UNDECIDED (any other status, a taken one with no txid, output 0 not
/// listed, or by derivation output 0 paying another key: the label is the
/// derivation's alone, so that is a refund under it to another client
/// key), or was never handed over (`failed` with no txid, whatever its
/// outputs: not counted). The others are LIVE.
///
/// A `completed` refund is answered (by derivation, of two the one whose
/// txid is the smaller as lowercase hex text; from a payment, two stand).
/// Otherwise a receipt is answered only when exactly one is taken and
/// nothing else live stands beside it; with anything live beside a taken
/// one, [`PaymentRefundError::RefundStands`] with every txid known. With
/// none taken, an undecided refund stands. By derivation, with none taken,
/// refunds that may come back stand too, as a refund issued again spends
/// other coins; from a payment they do not, however many (up to the
/// listing's bound, `list`), as a refund issued again spends the same
/// output: `None`.
/// A refund answered whose receipt cannot be assembled now is
/// [`PaymentRefundError::RefundStands`] with its txid.
///
/// The listing is read until it holds still ([`still_listing`]); an
/// action listed both under the label and as failed is one refund, at its
/// status under the label.
pub(super) async fn recover_with<S: RecoverStorage>(
    storage: &mut S,
    wanted: &Wanted<'_>,
) -> Result<Option<RefundInfo>, PaymentRefundError> {
    let listed = one_per_txid(still_listing(storage, &wanted.label).await?);

    let mut taken: Vec<Taken<'_>> = Vec::new();
    let mut may_come_back: Vec<&str> = Vec::new();
    let mut undecided: Vec<&str> = Vec::new();
    let mut undecided_count = 0;
    for action in &listed {
        let status = action.get("status").and_then(Value::as_str).unwrap_or("");
        let txid = txid_of(action);
        if status == "failed" && txid.is_none() {
            continue;
        }
        let satoshis = match output_0(action, wanted.locking_script) {
            Output0::Pays(satoshis) => Some(satoshis),
            // From a payment, another script is not this refund: a refund
            // issued again spends the same output, so at most one is mined.
            Output0::Other if wanted.spends.is_some() => continue,
            // By derivation the label is the derivation's alone: another
            // script is a refund under it to another client key.
            Output0::Other | Output0::NotListed => None,
        };
        match (TAKEN.contains(&status), status, txid, satoshis) {
            (true, _, Some(txid), Some(satoshis)) => {
                let read = match served(storage, txid).await {
                    Ok(Some((raw, proof))) => match check(&raw, satoshis, wanted) {
                        Check::OtherOutput => continue,
                        Check::Differs(why) => Err(why),
                        Check::Pays(satoshis) => Ok((raw, proof, satoshis)),
                    },
                    Ok(None) => Err("the server serves no transaction".to_string()),
                    Err(why) => Err(why),
                };
                taken.push(Taken {
                    txid,
                    completed: status == "completed",
                    read,
                });
            }
            (false, "failed", Some(txid), _) => {
                if !spends_another_output(storage, txid, wanted).await {
                    may_come_back.push(txid);
                }
            }
            (_, _, txid, _) => {
                if let Some(txid) = txid {
                    if spends_another_output(storage, txid, wanted).await {
                        continue;
                    }
                    undecided.push(txid);
                }
                undecided_count += 1;
            }
        }
    }

    let from_payment = wanted.spends.is_some();
    let completed: Vec<&Taken<'_>> = taken.iter().filter(|t| t.completed).collect();
    let smallest = completed.iter().min_by_key(|t| t.txid.to_ascii_lowercase());
    let answered = if let Some(smallest) = smallest {
        if from_payment && completed.len() > 1 {
            return Err(several(&taken, &may_come_back, &undecided, from_payment));
        }
        *smallest
    } else if !taken.is_empty() {
        match taken.as_slice() {
            [only] if may_come_back.is_empty() && undecided_count == 0 => only,
            _ => return Err(several(&taken, &may_come_back, &undecided, from_payment)),
        }
    } else if !from_payment && may_come_back.len() > 1 {
        return Err(several(&taken, &may_come_back, &undecided, from_payment));
    } else if undecided_count > 0 {
        let mut txids = undecided.clone();
        if !from_payment {
            txids.extend_from_slice(&may_come_back);
        }
        return Err(PaymentRefundError::RefundStands {
            txids: lowercase(&txids),
            debug: format!(
                "{undecided_count} refund(s) under the label not yet decided by the server: \
                 call again later"
            ),
        });
    } else if !from_payment && !may_come_back.is_empty() {
        return Err(PaymentRefundError::RefundStands {
            txids: lowercase(&may_come_back),
            debug: "the server answered the refund failed after it was handed over, and may \
                    still send it; a refund issued again under another derivation spends other \
                    coins, so both can be mined: hold the claim and issue no other"
                .to_string(),
        });
    } else {
        return Ok(None);
    };
    let txid = answered.txid;
    let (raw, proof, satoshis) = match &answered.read {
        Ok(read) => read.clone(),
        Err(why) => return Err(stands(txid, why)),
    };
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

/// The actions under `label` as one picture that holds still: a round
/// reads the label's listing, the failed listing, the label's listing
/// again and the failed listing again, and counts only when the first and
/// the third list the same (txid, status) of each action, and the second
/// and the fourth do (as multisets; actions with no txid by count and
/// status); at most [`ROUNDS`] rounds. Then the first listing and the
/// second, an action in both listed in both. A listing that never holds
/// still is [`PaymentRefundError::ListActions`], and so is an action a
/// failed listing lists at another status than `failed`: the storage
/// server does not serve the failed-actions label.
async fn still_listing<S: RecoverStorage>(
    storage: &mut S,
    label: &str,
) -> Result<Vec<Value>, PaymentRefundError> {
    let [under_label, failed] = list_args(label);
    for _ in 0..ROUNDS {
        let first = list(storage, &under_label).await?;
        let second = failed_list(storage, &failed).await?;
        let third = list(storage, &under_label).await?;
        let fourth = failed_list(storage, &failed).await?;
        if picture(&first) == picture(&third) && picture(&second) == picture(&fourth) {
            let mut listed = first;
            listed.extend(second);
            return Ok(listed);
        }
    }
    Err(PaymentRefundError::ListActions(format!(
        "the listing under the label changed while it was read, {ROUNDS} times: call again"
    )))
}

/// The failed listing: [`list`], every action in it `failed`.
async fn failed_list<S: RecoverStorage>(
    storage: &mut S,
    args: &Value,
) -> Result<Vec<Value>, PaymentRefundError> {
    let failed = list(storage, args).await?;
    if let Some(action) = failed
        .iter()
        .find(|a| a.get("status").and_then(Value::as_str) != Some("failed"))
    {
        let status = action.get("status").and_then(Value::as_str).unwrap_or("");
        return Err(PaymentRefundError::ListActions(format!(
            "the storage server does not serve the failed-actions label: it listed an \
             action at the status {status:?} under it"
        )));
    }
    Ok(failed)
}

/// Every action a listing lists, page by page: `args` with `limit`
/// [`PAGE`] and `offset` from 0, until the pages hold the server's
/// `totalActions` or a page comes back short. A listing of more than
/// [`MOST_ACTIONS`] actions is [`PaymentRefundError::ListActions`], and so
/// is one whose paging cannot be trusted: a page whose (txid, status) of
/// each action, in order, is an earlier page's, with a txid among them
/// (the server does not page), more actions read than `totalActions`, or
/// a short page before that count. A txid listed more than once is not by
/// itself a fault: actions of one txid are one refund, up to 199 of them.
/// From 200 actions of one txid at one status, once they fill two pages in
/// a row, the second page repeats the first: the listing answers
/// [`PaymentRefundError::ListActions`], as for a server that does not
/// page, since the two cannot be told apart from the listing. A door
/// therefore bounds how often it issues one refund again: a handful of
/// attempts, far below 200.
pub(super) async fn list<S: RecoverStorage>(
    storage: &mut S,
    args: &Value,
) -> Result<Vec<Value>, PaymentRefundError> {
    let mut actions: Vec<Value> = Vec::new();
    let mut pages: Vec<Vec<(String, String)>> = Vec::new();
    let untrusted = |why: &str| {
        PaymentRefundError::ListActions(format!(
            "the storage server's paging cannot be trusted: {why}"
        ))
    };
    loop {
        let mut page_args = args.clone();
        page_args["limit"] = json!(PAGE);
        page_args["offset"] = json!(actions.len());
        let answer = storage
            .list_actions(page_args)
            .await
            .map_err(PaymentRefundError::ListActions)?;
        let Some(Value::Array(page)) = answer.get("actions") else {
            return Err(PaymentRefundError::ListActions("no actions list".into()));
        };
        let total = answer.get("totalActions").and_then(Value::as_u64);
        let short = page.len() < PAGE;
        let seen: Vec<(String, String)> = page
            .iter()
            .map(|a| {
                let field = |name: &str| a.get(name).and_then(Value::as_str).unwrap_or("");
                (
                    field("txid").to_ascii_lowercase(),
                    field("status").to_string(),
                )
            })
            .collect();
        if seen.iter().any(|(txid, _)| !txid.is_empty()) && pages.contains(&seen) {
            return Err(untrusted("a page of the listing repeats an earlier page"));
        }
        pages.push(seen);
        actions.extend(page.iter().cloned());
        if actions.len() > MOST_ACTIONS || total.is_some_and(|t| t > MOST_ACTIONS as u64) {
            return Err(PaymentRefundError::ListActions(
                "more than 1,000 actions under the label: not read".to_string(),
            ));
        }
        if let Some(total) = total {
            let read = actions.len() as u64;
            if read > total {
                return Err(untrusted(&format!(
                    "{read} actions read of {total} counted"
                )));
            }
            if short && read < total {
                return Err(untrusted(&format!(
                    "a short page after {read} actions of {total} counted"
                )));
            }
            if read == total {
                return Ok(actions);
            }
        }
        if short {
            return Ok(actions);
        }
    }
}

/// The listed actions with one action per non-empty txid (compared as
/// lowercase text): actions of one txid are one refund, at the most
/// advanced status any of them shows ([`advance`]). Actions with no txid
/// are kept each.
fn one_per_txid(listed: Vec<Value>) -> Vec<Value> {
    let txid = |a: &Value| {
        a.get("txid")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase()
    };
    let status = |a: &Value| advance(a.get("status").and_then(Value::as_str).unwrap_or(""));
    let mut out: Vec<Value> = Vec::new();
    for action in listed {
        let id = txid(&action);
        if !id.is_empty() {
            if let Some(kept) = out.iter_mut().find(|a| txid(a) == id) {
                if status(&action) > status(kept) {
                    *kept = action;
                }
                continue;
            }
        }
        out.push(action);
    }
    out
}

/// How far a listed status has advanced: `completed` over `unproven` over
/// `sending` over any other status over `failed`.
pub(super) fn advance(status: &str) -> u8 {
    match status {
        "completed" => 4,
        "unproven" => 3,
        "sending" => 2,
        "failed" => 0,
        _ => 1,
    }
}

/// The (txid, status) of each listed action, as a multiset.
fn picture(actions: &[Value]) -> Vec<(&str, &str)> {
    let mut picture: Vec<(&str, &str)> = actions
        .iter()
        .map(|a| {
            (
                a.get("txid").and_then(Value::as_str).unwrap_or(""),
                a.get("status").and_then(Value::as_str).unwrap_or(""),
            )
        })
        .collect();
    picture.sort_unstable();
    picture
}

/// [`PaymentRefundError::RefundStands`] for several refunds under the
/// label: every txid known of the taken ones, the ones that may come back
/// and the undecided ones.
fn several(
    taken: &[Taken<'_>],
    may_come_back: &[&str],
    undecided: &[&str],
    from_payment: bool,
) -> PaymentRefundError {
    let mut txids: Vec<&str> = taken.iter().map(|t| t.txid).collect();
    txids.extend_from_slice(may_come_back);
    txids.extend_from_slice(undecided);
    let txids = lowercase(&txids);
    let debug = if from_payment {
        format!(
            "{} refunds of the payment stand; they spend one output, so at most one is mined, \
             and which one the chain takes is not decided: call again when one is mined",
            txids.len()
        )
    } else {
        format!(
            "{} refunds under the derivation stand; they spend other coins, so both can be \
             mined: hold the claim and issue no other",
            txids.len()
        )
    };
    PaymentRefundError::RefundStands { txids, debug }
}

/// The txids in lowercase, each once.
fn lowercase(txids: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for txid in txids {
        let txid = txid.to_ascii_lowercase();
        if !out.contains(&txid) {
            out.push(txid);
        }
    }
    out
}

/// A listed action's txid, when it is 64 hex characters.
fn txid_of(action: &Value) -> Option<&str> {
    let txid = action.get("txid").and_then(Value::as_str)?;
    (txid.len() == 64 && txid.bytes().all(|b| b.is_ascii_hexdigit())).then_some(txid)
}

/// A listed action's output 0 against the refund's locking script.
enum Output0 {
    /// It pays the key: its listed satoshis, `None` when the listing gives
    /// none.
    Pays(Option<u64>),
    /// It pays another locking script: from a payment not this refund; by
    /// derivation a refund under the derivation to another client key.
    Other,
    /// The listing gives no output 0, or no locking script for it, or the
    /// empty string as its locking script.
    NotListed,
}

/// What the listing says of `action`'s output 0.
fn output_0(action: &Value, locking_script: &str) -> Output0 {
    let script = action
        .get("outputs")
        .and_then(Value::as_array)
        .and_then(|outputs| {
            outputs
                .iter()
                .find(|o| o.get("outputIndex").and_then(Value::as_u64) == Some(0))
        })
        .and_then(|first| Some((first, first.get("lockingScript")?.as_str()?)))
        .filter(|(_, script)| !script.is_empty());
    match script {
        None => Output0::NotListed,
        Some((first, script)) if script.eq_ignore_ascii_case(locking_script) => {
            Output0::Pays(first.get("satoshis").and_then(Value::as_u64))
        }
        Some(_) => Output0::Other,
    }
}

/// From a payment, the transaction `txid`, when the server serves bytes
/// that can be read, spends another output than the payment's.
async fn spends_another_output<S: RecoverStorage>(
    storage: &mut S,
    txid: &str,
    wanted: &Wanted<'_>,
) -> bool {
    let Some(payment) = wanted.spends else {
        return false;
    };
    match served(storage, txid).await {
        Ok(Some((raw, _))) => Transaction::from_binary(&raw).is_ok_and(|tx| !spends(&tx, payment)),
        _ => false,
    }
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

/// What a taken refund's served transaction is against its listing.
enum Check {
    /// It spends the payment (for a refund from a payment) and its output 0
    /// is the listed one: its satoshis.
    Pays(u64),
    /// From a payment, it spends another output: not the payment's refund.
    OtherOutput,
    /// It cannot be read, or its output 0 is not the listed one.
    Differs(String),
}

/// The refund's transaction against the listing: it spends the payment
/// output (for a refund from a payment) and its output 0 is the listed
/// one.
fn check(raw: &[u8], satoshis: Option<u64>, wanted: &Wanted<'_>) -> Check {
    let tx = match Transaction::from_binary(raw) {
        Ok(tx) => tx,
        Err(e) => return Check::Differs(format!("the transaction served does not parse: {e}")),
    };
    if wanted.spends.is_some_and(|payment| !spends(&tx, payment)) {
        return Check::OtherOutput;
    }
    match (tx.outputs().first(), satoshis) {
        (Some(o), Some(listed))
            if o.satoshis == Some(listed)
                && hex::encode(o.locking_script.to_binary())
                    .eq_ignore_ascii_case(wanted.locking_script) =>
        {
            Check::Pays(listed)
        }
        _ => Check::Differs("its output 0 is not the one the server lists".to_string()),
    }
}

/// The transaction spends the payment output.
fn spends(tx: &Transaction, payment: &PaymentOutpoint) -> bool {
    tx.inputs().iter().any(|input| {
        input.source_output_index == payment.vout
            && input
                .get_source_txid()
                .is_ok_and(|t| t.to_string().eq_ignore_ascii_case(&payment.txid))
    })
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
