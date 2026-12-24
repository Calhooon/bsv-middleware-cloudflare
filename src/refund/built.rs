//! What the client holds of a refund's action that a storage server built,
//! before it signs it.
//!
//! A refund from the server's own coins ([`super::issue_refund`],
//! [`super::issue_refund_with_derivation`],
//! [`super::issue_refund_with_options`]) is built by the storage server: it
//! chooses the coins and adds the change. The client signs what it checked
//! itself:
//!
//! - output 0 is the refund asked, at its script and amount, and no other
//!   output pays that script;
//! - every other output is change, to a script the client derives from the
//!   derivation the server names under the wallet's own key, or the one
//!   charge of the server's that the host's cap admits
//!   ([`RefundOptions::with_storage_charge_cap`]);
//! - every input's amount and script are read from its source transaction in
//!   the action's `inputBeef`, whose hash is the outpoint's txid;
//! - the action has at most [`REFUND_INPUTS_LIMIT`] inputs and
//!   [`REFUND_CHANGE_OUTPUTS_LIMIT`] change outputs;
//! - the fee, inputs less outputs, is within the refund's size at a rate
//!   ([`RefundOptions::with_fee_rate`]) and within a cap whatever its size
//!   ([`RefundOptions::with_fee_cap`]).
//!
//! Anything else is not signed: the action is aborted at the server and the
//! refund answers [`RefundError::CreateAction`], which
//! [`RefundError::refused_action`] reads as a [`RefusedAction`].

use super::payment::{template_beef, REFUND_UNLOCK_BYTES};
use super::{signer, RefundError, RefundInfo};
use bsv_middleware_core::brc29::{brc29_key_id, brc29_protocol, p2pkh_locking_script_hex};
use bsv_sdk::primitives::from_base64;
use bsv_sdk::transaction::{Beef, Transaction};
use bsv_sdk::wallet::{Counterparty, KeyDeriverApi, ProtoWallet};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// The fee rate a refund from the server's own coins is held within when the
/// host sets none ([`RefundOptions::with_fee_rate`]), in satoshis per 1,000
/// bytes.
///
/// A storage server that builds at 100 or 101 satoshis per 1,000 bytes asks
/// 23 satoshis for a refund of one coin with change, and may leave to the fee
/// a change too small to be worth an output (under 40 satoshis at that
/// rate). The bound for that refund at this rate is 113.
pub const REFUND_FEE_BOUND_SATS_PER_KB: u64 = 500;

/// The most a refund from the server's own coins pays as fee, in satoshis,
/// whatever its size, when the host sets no cap of its own
/// ([`RefundOptions::with_fee_cap`]).
///
/// A refund of [`REFUND_INPUTS_LIMIT`] coins and
/// [`REFUND_CHANGE_OUTPUTS_LIMIT`] change outputs is 15,288 bytes: 1,545
/// satoshis at 101 satoshis per 1,000 bytes.
pub const REFUND_FEE_CAP_SATS: u64 = 2_000;

/// The most change outputs a refund from the server's own coins carries.
///
/// The reference's storage server adds eight at most unless its operator
/// sets more, and `bsv-wallet-infra-cloudflare` one.
pub const REFUND_CHANGE_OUTPUTS_LIMIT: u64 = 16;

/// The most coins a refund from the server's own coins spends.
///
/// Neither the reference's storage server nor `bsv-wallet-infra-cloudflare`
/// states a ceiling: each takes coins until the refund and its fee are
/// covered. A wallet whose coins are smaller than a hundredth of a refund
/// merges them first, or refunds from the payment
/// ([`super::issue_refund_from_payment`]).
pub const REFUND_INPUTS_LIMIT: u64 = 100;

/// What a host allows a storage server beside the refund it asks for
/// ([`super::issue_refund_with_options`]). [`RefundOptions::new`] allows no
/// charge, and a fee within [`REFUND_FEE_BOUND_SATS_PER_KB`] and
/// [`REFUND_FEE_CAP_SATS`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RefundOptions {
    charge_cap: Option<u64>,
    fee_rate: Option<u64>,
    fee_cap: Option<u64>,
}

impl RefundOptions {
    /// No charge of the storage server's, the stated fee bound.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Accept one charge of the storage server's, of at most `satoshis`, in
    /// one refund. The charge must state its purpose, and the result names
    /// it ([`RefundSpend::charge`]). With no cap set, a charge is refused.
    #[must_use]
    pub fn with_storage_charge_cap(mut self, satoshis: u64) -> Self {
        self.charge_cap = Some(satoshis);
        self
    }

    /// Hold the fee within `satoshis_per_kb` satoshis per 1,000 bytes, in
    /// place of [`REFUND_FEE_BOUND_SATS_PER_KB`]. The bound is the refund's
    /// size at this rate, rounded up, each input counted with a
    /// [`REFUND_UNLOCK_BYTES`] unlock, each output as a P2PKH output, and at
    /// least one change output. A host sets it above its storage server's
    /// own rate: a change too small to be worth an output may be left to
    /// the fee.
    #[must_use]
    pub fn with_fee_rate(mut self, satoshis_per_kb: u64) -> Self {
        self.fee_rate = Some(satoshis_per_kb);
        self
    }

    /// Hold the fee within `satoshis` whatever the refund's size, in place
    /// of [`REFUND_FEE_CAP_SATS`]. The fee is held to the lesser of this cap
    /// and the bound of the rate ([`Self::with_fee_rate`]).
    #[must_use]
    pub fn with_fee_cap(mut self, satoshis: u64) -> Self {
        self.fee_cap = Some(satoshis);
        self
    }
}

/// A charge the storage server added to a refund, accepted within the
/// host's cap.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StorageCharge {
    /// The charge, in satoshis.
    pub satoshis: u64,
    /// The purpose the server stated for it, at most 200 characters.
    pub purpose: String,
}

/// Every satoshi of the coins a refund spent beside the refund itself: the
/// coins are the refund, `fee`, the `charge` and `change` together.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RefundSpend {
    /// The transaction's fee, in satoshis.
    pub fee: u64,
    /// The storage server's charge, when one was accepted.
    pub charge: Option<StorageCharge>,
    /// What returned to the wallet as change, in satoshis: the sum of
    /// `change_outputs`.
    pub change: u64,
    /// Each output that returned to the wallet, in the transaction's order.
    pub change_outputs: Vec<ChangeOutput>,
}

/// An output of a refund that returned to the server's wallet, and the
/// derivation whose key spends it.
///
/// The output is P2PKH to a BRC-29 key of the wallet's own: protocol
/// `[2, "3241645161d8"]`, key ID `"<derivation_prefix> <derivation_suffix>"`,
/// the wallet as its own counterparty (`self`). The storage server keeps the
/// same derivation for the coin; a host that saves this one can spend the
/// output with its server key alone.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ChangeOutput {
    /// The output's index in the refund's transaction.
    pub vout: u32,
    /// The output's amount, in satoshis.
    pub satoshis: u64,
    /// The derivation prefix, as the storage server named it.
    pub derivation_prefix: String,
    /// The derivation suffix, as the storage server named it.
    pub derivation_suffix: String,
}

/// A refund issued by [`super::issue_refund_with_options`],
/// [`super::issue_refund_with_spend`] or
/// [`super::issue_refund_from_payment_with_spend`], and what it spent beside
/// the refund.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct RefundWithSpend {
    /// The refund, as [`super::issue_refund`],
    /// [`super::issue_refund_with_derivation`] and
    /// [`super::issue_refund_from_payment`] return it.
    pub refund: RefundInfo,
    /// What left the wallet beside it, and what came back.
    pub spend: RefundSpend,
}

/// What a refund's transaction holds beside the refund
/// ([`RefundInfo::beside_refund`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct BesideRefund {
    /// The transaction's fee, in satoshis: its inputs less its outputs.
    pub fee: u64,
    /// The outputs after the refund, in satoshis: the wallet's change and,
    /// only for a refund issued under a cap, the storage server's charge.
    pub other_outputs: u64,
}

impl RefundInfo {
    /// The fee this refund paid and what its other outputs hold, read from
    /// [`RefundInfo::transaction`]. `None` when the transaction does not
    /// carry the source of every input: a receipt recovered once the refund
    /// is mined may carry the refund's own proof alone.
    pub fn beside_refund(&self) -> Option<BesideRefund> {
        let beef = Beef::from_binary(&from_base64(&self.transaction).ok()?).ok()?;
        let tx = held_transaction(&beef, &self.txid)?;
        let mut inputs = 0u64;
        for input in tx.inputs() {
            let txid = input.get_source_txid().ok()?.to_string();
            let source = held_transaction(&beef, &txid)?;
            let (satoshis, _) = output_of(&source, input.source_output_index)?;
            inputs = inputs.checked_add(satoshis)?;
        }
        let mut outputs = tx.outputs().iter();
        let refund = outputs.next()?.satoshis?;
        let mut other_outputs = 0u64;
        for output in outputs {
            other_outputs = other_outputs.checked_add(output.satoshis?)?;
        }
        Some(BesideRefund {
            fee: inputs.checked_sub(refund)?.checked_sub(other_outputs)?,
            other_outputs,
        })
    }
}

/// An action a storage server built for a refund that the client did not
/// sign. Nothing was sent. Read from a [`RefundError`] by
/// [`RefundError::refused_action`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RefusedAction {
    /// The rule the action did not keep.
    pub rule: RefusedRule,
    /// Why the action could not be aborted at the server, when it could
    /// not: its coins may stay held until the server releases them. `None`
    /// when it was aborted.
    pub abort_error: Option<String>,
}

/// The rule an action built by a storage server did not keep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum RefusedRule {
    /// The refund asked is output 0, at its script and amount, and is there
    /// once.
    AskedOutput,
    /// A charge is taken only within the cap the host set.
    Charge {
        /// The charge the server asked, in satoshis.
        satoshis: u64,
        /// The purpose the server stated for it, at most 200 characters.
        purpose: String,
        /// The host's cap; `None` when it set none.
        cap: Option<u64>,
    },
    /// One refund carries one charge at most.
    SecondCharge {
        /// The second charge the server asked, in satoshis.
        satoshis: u64,
        /// The purpose the server stated for it, at most 200 characters.
        purpose: String,
    },
    /// Change pays a script the wallet derives.
    Change {
        /// The output's index.
        vout: u64,
        /// The output's amount, in satoshis.
        satoshis: u64,
    },
    /// Every output is the refund asked, the wallet's change or a charge
    /// that states its purpose.
    UnknownOutput {
        /// The output's index.
        vout: u64,
        /// The output's amount, in satoshis.
        satoshis: u64,
    },
    /// Every input is there once, its source transaction is in the action's
    /// `inputBeef`, and the amount and script the server states for it are
    /// that transaction's.
    Input {
        /// The input's index.
        vin: u64,
    },
    /// The fee is within the bound.
    Fee {
        /// The fee the action implies, in satoshis.
        satoshis: u64,
        /// The bound for it, in satoshis: the lesser of the refund's size
        /// at the rate and the cap.
        bound: u64,
    },
    /// The action has at most [`REFUND_CHANGE_OUTPUTS_LIMIT`] change
    /// outputs.
    ChangeOutputs {
        /// The most it may have.
        limit: u64,
    },
    /// The action has at most [`REFUND_INPUTS_LIMIT`] inputs.
    Inputs {
        /// The inputs it has.
        count: u64,
        /// The most it may have.
        limit: u64,
    },
    /// The inputs cover the outputs.
    Uncovered {
        /// The inputs' sum, in satoshis.
        inputs: u64,
        /// The outputs' sum, in satoshis.
        outputs: u64,
    },
    /// The action has its inputs and outputs, each with the members the
    /// client reads.
    Malformed,
}

impl std::fmt::Display for RefusedRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AskedOutput => f.write_str("output 0 is not the refund asked, once"),
            Self::Charge {
                satoshis,
                purpose,
                cap: Some(cap),
            } => write!(
                f,
                "the storage server asks a charge of {satoshis} satoshis ({purpose:?}), \
                 above the cap of {cap}"
            ),
            Self::Charge {
                satoshis,
                purpose,
                cap: None,
            } => write!(
                f,
                "the storage server asks a charge of {satoshis} satoshis ({purpose:?}), \
                 and no cap is set"
            ),
            Self::SecondCharge { satoshis, purpose } => write!(
                f,
                "the storage server asks a second charge, of {satoshis} satoshis ({purpose:?})"
            ),
            Self::Change { vout, satoshis } => write!(
                f,
                "output {vout} ({satoshis} satoshis) is change to a script the wallet does not derive"
            ),
            Self::UnknownOutput { vout, satoshis } => write!(
                f,
                "output {vout} ({satoshis} satoshis) is not the refund, change or a stated charge"
            ),
            Self::Input { vin } => {
                write!(f, "input {vin} does not match its source transaction")
            }
            Self::Fee { satoshis, bound } => {
                write!(f, "the fee is {satoshis} satoshis, above the bound of {bound}")
            }
            Self::ChangeOutputs { limit } => {
                write!(f, "the action has more than {limit} change outputs")
            }
            Self::Inputs { count, limit } => {
                write!(f, "the action has {count} inputs, more than {limit}")
            }
            Self::Uncovered { inputs, outputs } => write!(
                f,
                "the inputs hold {inputs} satoshis and the outputs {outputs}"
            ),
            Self::Malformed => f.write_str("the action's inputs or outputs cannot be read"),
        }
    }
}

/// What the text of a [`RefusedAction`] begins with. A failed call's text
/// begins with its own error's name, so a server's words never do.
const REFUSED: &str = "refused before signing: ";

/// What introduces the [`RefusedAction`] itself, as JSON, at the text's end.
const REFUSED_MARK: &str = " [refused: ";

impl RefundError {
    /// The action the client refused to sign, when this error is that
    /// refusal: a [`RefundError::CreateAction`] the client answered itself.
    /// `None` for any other error, a storage server's own refusal among
    /// them.
    pub fn refused_action(&self) -> Option<RefusedAction> {
        let Self::CreateAction(text) = self else {
            return None;
        };
        let (_, marked) = text.strip_prefix(REFUSED)?.rsplit_once(REFUSED_MARK)?;
        serde_json::from_str(marked.strip_suffix(']')?).ok()
    }
}

impl From<RefusedAction> for RefundError {
    fn from(refused: RefusedAction) -> Self {
        // The JSON holds no array, so every `[` in it stands in a string:
        // escaped, the last mark in the text is the client's own.
        let marked = serde_json::to_string(&refused)
            .unwrap_or_default()
            .replace('[', "\\u005b");
        let text = with_abort_error(refused.rule.to_string(), refused.abort_error.as_deref());
        Self::CreateAction(format!("{REFUSED}{text}{REFUSED_MARK}{marked}]"))
    }
}

/// `text`, and why the action could not be aborted when it could not.
pub(super) fn with_abort_error(text: String, abort_error: Option<&str>) -> String {
    match abort_error {
        Some(why) => format!("{text}; the action was not aborted: {why}"),
        None => text,
    }
}

/// A server's words, at most 200 characters.
pub(super) fn bounded(words: &str) -> String {
    words.chars().take(200).collect()
}

/// An action that keeps every rule, as the client signs it.
pub(super) struct Checked {
    /// The server's template, each script and amount in it the one checked.
    pub(super) template: Value,
    /// The template's `inputBeef`.
    pub(super) beef: Beef,
    pub(super) spend: RefundSpend,
}

/// Why an action is not signed.
pub(super) enum Unsigned {
    /// It does not keep a rule.
    Rule(RefusedRule),
    /// Its `inputBeef` cannot be read, or a later step failed.
    Step(RefundError),
}

impl From<RefusedRule> for Unsigned {
    fn from(rule: RefusedRule) -> Self {
        Self::Rule(rule)
    }
}

/// Checks the action `template` that a storage server built for a refund of
/// `satoshis` to `locking_script` (hex) from `wallet`'s coins, by the rules
/// the module states, and answers it as the client signs it: every script
/// and amount the one checked, the version and lock time the ones asked.
pub(super) fn check(
    wallet: &ProtoWallet,
    mut template: Value,
    locking_script: &str,
    satoshis: u64,
    options: &RefundOptions,
) -> Result<Checked, Unsigned> {
    let prefix = member(&template, "derivationPrefix").to_string();
    let outputs = template
        .get_mut("outputs")
        .and_then(Value::as_array_mut)
        .ok_or(RefusedRule::Malformed)?;
    let asked = outputs.first().ok_or(RefusedRule::AskedOutput)?;
    if !member(asked, "lockingScript").eq_ignore_ascii_case(locking_script)
        || amount(asked, "satoshis") != Some(satoshis)
    {
        return Err(RefusedRule::AskedOutput.into());
    }
    let mut output_count = outputs.len() as u64;
    let mut paid = satoshis;
    let mut spend = RefundSpend {
        fee: 0,
        charge: None,
        change: 0,
        change_outputs: Vec::new(),
    };
    for (vout, output) in (0u64..).zip(outputs.iter_mut()).skip(1) {
        let satoshis = amount(output, "satoshis").ok_or(RefusedRule::Malformed)?;
        paid = paid.checked_add(satoshis).ok_or(RefusedRule::Malformed)?;
        let script = member(output, "lockingScript").to_ascii_lowercase();
        if script.eq_ignore_ascii_case(locking_script) {
            return Err(RefusedRule::AskedOutput.into());
        }
        let suffix = member(output, "derivationSuffix").to_string();
        let derived = change_script(wallet, &prefix, &suffix);
        if let Some(derived) = derived.filter(|d| script.is_empty() || script == *d) {
            if spend.change_outputs.len() as u64 == REFUND_CHANGE_OUTPUTS_LIMIT {
                let limit = REFUND_CHANGE_OUTPUTS_LIMIT;
                return Err(RefusedRule::ChangeOutputs { limit }.into());
            }
            output["lockingScript"] = json!(derived);
            // Within `paid`, which did not overflow.
            spend.change += satoshis;
            spend.change_outputs.push(ChangeOutput {
                vout: u32::try_from(vout).map_err(|_| RefusedRule::Malformed)?,
                satoshis,
                derivation_prefix: prefix.clone(),
                derivation_suffix: suffix,
            });
            continue;
        }
        let purpose = member(output, "purpose");
        if purpose == "change" {
            return Err(RefusedRule::Change { vout, satoshis }.into());
        }
        if member(output, "providedBy") != "storage" || purpose.is_empty() || script.is_empty() {
            return Err(RefusedRule::UnknownOutput { vout, satoshis }.into());
        }
        let purpose = bounded(purpose);
        if spend.charge.is_some() {
            return Err(RefusedRule::SecondCharge { satoshis, purpose }.into());
        }
        if options.charge_cap.is_none_or(|cap| satoshis > cap) {
            let cap = options.charge_cap;
            return Err(RefusedRule::Charge {
                satoshis,
                purpose,
                cap,
            }
            .into());
        }
        spend.charge = Some(StorageCharge { satoshis, purpose });
    }

    let beef = template_beef(&template).map_err(Unsigned::Step)?;
    let inputs = template
        .get_mut("inputs")
        .and_then(Value::as_array_mut)
        .ok_or(RefusedRule::Malformed)?;
    let input_count = inputs.len() as u64;
    if input_count > REFUND_INPUTS_LIMIT {
        let (count, limit) = (input_count, REFUND_INPUTS_LIMIT);
        return Err(RefusedRule::Inputs { count, limit }.into());
    }
    let mut spent = 0u64;
    let mut outpoints = BTreeSet::new();
    for (vin, input) in (0u64..).zip(inputs.iter_mut()) {
        let (satoshis, script) =
            source_of(&beef, input, &mut outpoints).ok_or(RefusedRule::Input { vin })?;
        spent = spent.checked_add(satoshis).ok_or(RefusedRule::Malformed)?;
        input["sourceSatoshis"] = json!(satoshis);
        input["sourceLockingScript"] = json!(script);
    }

    spend.fee = spent.checked_sub(paid).ok_or(RefusedRule::Uncovered {
        inputs: spent,
        outputs: paid,
    })?;
    if spend.change_outputs.is_empty() {
        output_count += 1;
    }
    let rate = options.fee_rate.unwrap_or(REFUND_FEE_BOUND_SATS_PER_KB);
    let cap = options.fee_cap.unwrap_or(REFUND_FEE_CAP_SATS);
    let bound = fee_bound(input_count, output_count, rate).min(cap);
    if spend.fee > bound {
        return Err(RefusedRule::Fee {
            satoshis: spend.fee,
            bound,
        }
        .into());
    }
    template["version"] = json!(1);
    template["lockTime"] = json!(0);
    Ok(Checked {
        template,
        beef,
        spend,
    })
}

/// The text member `name` of `value`, or the empty string.
fn member<'a>(value: &'a Value, name: &str) -> &'a str {
    value.get(name).and_then(Value::as_str).unwrap_or("")
}

/// The whole number `name` of `value`.
fn amount(value: &Value, name: &str) -> Option<u64> {
    value.get(name).and_then(Value::as_u64)
}

/// The P2PKH script (hex) of the wallet's own change key for a derivation,
/// as the signer derives it: BRC-29, the wallet as its own counterparty.
fn change_script(wallet: &ProtoWallet, prefix: &str, suffix: &str) -> Option<String> {
    if prefix.is_empty() || suffix.is_empty() {
        return None;
    }
    let key = wallet
        .key_deriver()
        .derive_private_key(
            &brc29_protocol(),
            &brc29_key_id(prefix, suffix),
            &Counterparty::Self_,
        )
        .ok()?;
    Some(p2pkh_locking_script_hex(&key.public_key().to_compressed()))
}

/// The amount and script (hex) of the output `input` spends, read from its
/// source transaction in `beef`: `None` when the source is not there, when
/// the server states another amount or script, or when an earlier input
/// spends the same output.
fn source_of(
    beef: &Beef,
    input: &Value,
    outpoints: &mut BTreeSet<(String, u32)>,
) -> Option<(u64, String)> {
    let txid = member(input, "sourceTxid").to_ascii_lowercase();
    let vout = u32::try_from(amount(input, "sourceVout")?).ok()?;
    let (satoshis, script) = output_of(&held_transaction(beef, &txid)?, vout)?;
    let stated = amount(input, "sourceSatoshis") == Some(satoshis)
        && member(input, "sourceLockingScript").eq_ignore_ascii_case(&script);
    (stated && outpoints.insert((txid, vout))).then_some((satoshis, script))
}

/// The transaction whose bytes, held by `beef`, hash to `txid`.
fn held_transaction(beef: &Beef, txid: &str) -> Option<Transaction> {
    let raw = beef
        .find_txid(bsv_sdk::Txid::from_hex(txid).ok()?)?
        .raw_tx_or_compute()?;
    if !signer::compute_txid(&raw).eq_ignore_ascii_case(txid) {
        return None;
    }
    Transaction::from_binary(&raw).ok()
}

/// The amount and script (hex) of output `vout` of `tx`.
fn output_of(tx: &Transaction, vout: u32) -> Option<(u64, String)> {
    let output = tx.outputs().get(usize::try_from(vout).ok()?)?;
    Some((
        output.satoshis?,
        hex::encode(output.locking_script.to_binary()),
    ))
}

/// The most a refund of `inputs` inputs and `outputs` outputs pays as fee
/// at `rate` satoshis per 1,000 bytes: each input counted with a
/// [`REFUND_UNLOCK_BYTES`] unlock and each output as a P2PKH output.
fn fee_bound(inputs: u64, outputs: u64, rate: u64) -> u64 {
    let count_bytes = |count: u64| match count {
        0..=0xfc => 1u128,
        0xfd..=0xffff => 3,
        _ => 5,
    };
    // outpoint, unlock length, unlock, sequence; satoshis, script length,
    // script; version and lock time
    let input = u128::from(32 + 4 + 1 + REFUND_UNLOCK_BYTES + 4);
    let output = 8 + 1 + 25;
    let size = 8
        + count_bytes(inputs)
        + count_bytes(outputs)
        + u128::from(inputs) * input
        + u128::from(outputs) * output;
    let bound = size.saturating_mul(u128::from(rate)).div_ceil(1000);
    u64::try_from(bound).unwrap_or(u64::MAX)
}
