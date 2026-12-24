//! A refund from the server's own coins under the host's options: the cap
//! for a storage server's charge, the fee rate, what the answer names, and
//! the refusal a host reads. The stand-in storage server is `coins_tests`'.

use super::coins_tests::{
    action, add_output, asked_script, charge, wallet, Storage, ANOTHER_SCRIPT, ASKED, CHANGE, COIN,
    FEE,
};
use super::payment::{RefundStorage, Refusal};
use super::{
    issue_refund, issue_refund_from_payment, issue_refund_from_payment_with_spend,
    issue_refund_with_derivation, issue_refund_with_options, issue_refund_with_spend,
    refund_from_coins, refund_from_coins_with, BesideRefund, ChangeOutput, PaymentOutpoint,
    PaymentRefundError, RefundError, RefundInfo, RefundOptions, RefundSpend, RefusedAction,
    RefusedRule, Sent, StorageCharge, REFUND_CHANGE_OUTPUTS_LIMIT, REFUND_FEE_BOUND_SATS_PER_KB,
    REFUND_FEE_CAP_SATS, REFUND_INPUTS_LIMIT,
};
use bsv_middleware_core::brc29::expected_locking_script;
use bsv_sdk::primitives::{to_base64, PrivateKey};
use bsv_sdk::script::{LockingScript, UnlockingScript};
use bsv_sdk::transaction::{Beef, MerklePath, Transaction, TransactionInput, TransactionOutput};
use bsv_sdk::Txid;
use serde_json::{json, Value};

/// The refund's steps over `storage` under `options`.
async fn run<S: RefundStorage>(
    storage: &mut S,
    options: &RefundOptions,
) -> Result<Sent, RefundError> {
    let script = asked_script();
    refund_from_coins_with(storage, &wallet(), &script, ASKED, "r", &[], options).await
}

/// `action` is not signed under `options`, and is aborted: the rule it did
/// not keep.
async fn refused(action: Value, options: &RefundOptions) -> RefusedRule {
    let mut storage = Storage::building(action);
    let Err(err) = run(&mut storage, options).await else {
        panic!("signed");
    };
    assert!(storage.handed.is_none());
    assert_eq!(storage.calls, ["createAction", "abortAction ref"]);
    let refused = err.refused_action().expect("a refused action");
    assert_eq!(refused.abort_error, None);
    refused.rule
}

/// The action's change of `satoshis`, at output 1.
fn change_output(satoshis: u64) -> ChangeOutput {
    ChangeOutput {
        vout: 1,
        satoshis,
        derivation_prefix: "c2VydmVy".into(),
        derivation_suffix: "Y2hhbmdl".into(),
    }
}

fn commission(satoshis: u64, cap: Option<u64>) -> RefusedRule {
    RefusedRule::Charge {
        satoshis,
        purpose: "storage-commission".into(),
        cap,
    }
}

#[tokio::test]
async fn a_built_refund_carries_only_the_outputs_asked_the_wallets_change_and_a_charge_within_the_cap(
) {
    let options = RefundOptions::new().with_storage_charge_cap(1_000);
    for satoshis in [1, 1_000] {
        let mut built = action();
        add_output(&mut built, charge(satoshis));
        let mut storage = Storage::building(built);
        let Ok(sent) = run(&mut storage, &options).await else {
            panic!("not signed");
        };
        let expected = RefundSpend {
            fee: FEE,
            charge: Some(StorageCharge {
                satoshis,
                purpose: "storage-commission".into(),
            }),
            change: CHANGE - satoshis,
            change_outputs: vec![change_output(CHANGE - satoshis)],
        };
        assert_eq!(sent.spend, expected);
        assert_eq!(COIN, ASKED + FEE + satoshis + expected.change);
        let handed = storage.handed.unwrap();
        assert_eq!(handed.id(), sent.txid);
        assert_eq!(handed.outputs().len(), 3);
        assert_eq!(handed.outputs()[2].satoshis, Some(satoshis));
        let script = hex::encode(handed.outputs()[2].locking_script.to_binary());
        assert_eq!(script, ANOTHER_SCRIPT);
    }

    // An output that states no purpose is no charge.
    let mut built = action();
    let mut unnamed = charge(10);
    unnamed["purpose"] = Value::Null;
    add_output(&mut built, unnamed);
    let (vout, satoshis) = (2, 10);
    assert_eq!(
        refused(built, &options).await,
        RefusedRule::UnknownOutput { vout, satoshis }
    );
}

#[tokio::test]
async fn a_charge_above_the_cap_is_refused_and_named() {
    let options = RefundOptions::new().with_storage_charge_cap(1_000);
    let mut built = action();
    add_output(&mut built, charge(1_001));
    let rule = refused(built, &options).await;
    assert_eq!(rule, commission(1_001, Some(1_000)));
}

#[tokio::test]
async fn a_charge_with_no_cap_set_is_refused_and_named() {
    let mut built = action();
    add_output(&mut built, charge(1));
    let rule = refused(built, &RefundOptions::new()).await;
    assert_eq!(rule, commission(1, None));
}

#[tokio::test]
async fn a_refund_carries_one_charge_at_most() {
    let options = RefundOptions::new().with_storage_charge_cap(1_000);
    let mut built = action();
    add_output(&mut built, charge(10));
    add_output(&mut built, charge(20));
    assert_eq!(
        refused(built, &options).await,
        RefusedRule::SecondCharge {
            satoshis: 20,
            purpose: "storage-commission".into(),
        }
    );
}

/// The answer names the fee and the change where there is no charge.
#[tokio::test]
async fn the_answer_names_the_fee_and_the_change() {
    let options = RefundOptions::new().with_storage_charge_cap(1_000);
    for options in [RefundOptions::new(), options] {
        let Ok(sent) = run(&mut Storage::building(action()), &options).await else {
            panic!("not signed");
        };
        let expected = RefundSpend {
            fee: FEE,
            charge: None,
            change: CHANGE,
            change_outputs: vec![change_output(CHANGE)],
        };
        assert_eq!(sent.spend, expected);
    }
}

#[tokio::test]
async fn the_fee_is_within_the_hosts_rate() {
    // 225 bytes at 102 satoshis per 1,000 bytes, rounded up: 23.
    let options = RefundOptions::new().with_fee_rate(102);
    assert!(run(&mut Storage::building(action()), &options)
        .await
        .is_ok());

    let mut built = action();
    built["outputs"][1]["satoshis"] = json!(CHANGE - 1);
    let (satoshis, bound) = (FEE + 1, FEE);
    assert_eq!(
        refused(built.clone(), &options).await,
        RefusedRule::Fee { satoshis, bound }
    );
    let options = RefundOptions::new().with_fee_rate(REFUND_FEE_BOUND_SATS_PER_KB);
    assert!(run(&mut Storage::building(built), &options).await.is_ok());
}

/// The bound counts a charge as a P2PKH output, whatever its script's
/// length.
#[tokio::test]
async fn the_fee_bound_does_not_grow_with_a_charges_script() {
    let options = RefundOptions::new().with_storage_charge_cap(1_000);
    let mut built = action();
    let mut long = charge(10);
    long["lockingScript"] = json!("51".repeat(10_000));
    add_output(&mut built, long);
    built["outputs"][1]["satoshis"] = json!(CHANGE - 10 - 1_000);
    // 259 bytes at 500 satoshis per 1,000 bytes, rounded up.
    let (satoshis, bound) = (FEE + 1_000, 130);
    assert_eq!(
        refused(built, &options).await,
        RefusedRule::Fee { satoshis, bound }
    );
}

/// The refund of [`ASKED`] from `inputs` coins of [`COIN`], with `changes`
/// change outputs, that pays `fee` and the outputs in `more`.
fn wide(inputs: u64, changes: u64, fee: u64, more: &[Value]) -> Value {
    let mut built = action();
    let coin = built["inputs"][0].clone();
    let script = LockingScript::from_hex(coin["sourceLockingScript"].as_str().unwrap()).unwrap();
    let mut source = Transaction::new();
    let mut input = TransactionInput::new(Txid::from_hex(&"00".repeat(32)).unwrap(), 0);
    input.set_unlocking_script(UnlockingScript::new());
    source.add_input(input).unwrap();
    for _ in 0..inputs {
        let output = TransactionOutput::new(COIN, script.clone());
        source.add_output(output).unwrap();
    }
    let txid = source.id();
    let proof = MerklePath::from_coinbase_txid(Txid::from_hex(&txid).unwrap(), 800_000);
    let mut beef = Beef::new();
    let bump = beef.merge_bump(proof);
    beef.merge_raw_tx(source.to_binary(), Some(bump)).unwrap();
    built["inputBeef"] = json!(beef.to_binary().unwrap());
    let coins = (0..inputs).map(|vin| {
        let mut coin = coin.clone();
        coin["vin"] = json!(vin);
        coin["sourceTxid"] = json!(txid);
        coin["sourceVout"] = json!(vin);
        coin
    });
    built["inputs"] = coins.collect();

    let charged: u64 = more.iter().map(|o| o["satoshis"].as_u64().unwrap()).sum();
    let back = COIN * inputs - ASKED - fee - charged;
    let mut outputs = vec![built["outputs"][0].clone()];
    for nth in 0..changes {
        let mut change = built["outputs"][1].clone();
        let rest = if nth == 0 { back % changes } else { 0 };
        change["vout"] = json!(nth + 1);
        change["satoshis"] = json!(back / changes + rest);
        change["derivationSuffix"] = json!(to_base64(format!("change {nth}").as_bytes()));
        outputs.push(change);
    }
    outputs.extend(more.iter().cloned());
    built["outputs"] = json!(outputs);
    built
}

/// `built` is signed under `options`: what it spent.
async fn spent(built: Value, options: &RefundOptions) -> RefundSpend {
    let mut storage = Storage::building(built);
    let Ok(sent) = run(&mut storage, options).await else {
        panic!("not signed");
    };
    assert!(storage.handed.is_some());
    sent.spend
}

/// The size a storage server counts for a refund, in bytes: 148 or 147 an
/// input by the unlock it counts (107 or 106), 34 an output.
fn counted(inputs: u64, unlock: u64, outputs: u64) -> u64 {
    8 + 1 + 1 + inputs * (36 + 1 + unlock + 4) + outputs * 34
}

/// The most coins a refund spends, with the most change each storage server
/// adds, at its own rate, is signed: eight change outputs and a charge at
/// 100 satoshis per 1,000 bytes, one at 101; and so is that fee with a
/// change too small to be worth an output left in it.
#[tokio::test]
async fn the_largest_refund_each_storage_server_builds_is_signed() {
    let options = RefundOptions::new().with_storage_charge_cap(1_000);
    let coins = REFUND_INPUTS_LIMIT;
    let reference = (counted(coins, 107, 10) * 100).div_ceil(1000);
    assert_eq!(reference, 1_515);
    let spend = spent(wide(coins, 8, reference, &[charge(1_000)]), &options).await;
    assert_eq!((spend.fee, spend.change_outputs.len()), (reference, 8));

    let other = (counted(coins, 106, 2) * 101).div_ceil(1000);
    assert_eq!(other, 1_493);
    let spend = spent(wide(coins, 1, other, &[]), &RefundOptions::new()).await;
    assert_eq!((spend.fee, spend.change_outputs.len()), (other, 1));

    let spend = spent(wide(coins, 1, other + 44, &[]), &RefundOptions::new()).await;
    assert_eq!(spend.fee, other + 44);
}

#[tokio::test]
async fn a_refund_has_at_most_sixteen_change_outputs() {
    let limit = REFUND_CHANGE_OUTPUTS_LIMIT;
    assert_eq!(limit, 16);
    let options = RefundOptions::new();
    let spend = spent(wide(1, limit, 100, &[]), &options).await;
    assert_eq!(spend.change_outputs.len(), 16);
    assert_eq!(spend.change, COIN - ASKED - 100);
    let rule = refused(wide(1, limit + 1, 100, &[]), &options).await;
    assert_eq!(rule, RefusedRule::ChangeOutputs { limit });
    assert!(rule.to_string().contains("16 change outputs"), "{rule}");
}

#[tokio::test]
async fn a_refund_spends_at_most_a_hundred_coins() {
    let limit = REFUND_INPUTS_LIMIT;
    assert_eq!(limit, 100);
    let options = RefundOptions::new();
    assert_eq!(spent(wide(limit, 1, 1_500, &[]), &options).await.fee, 1_500);
    let rule = refused(wide(limit + 1, 1, 1_500, &[]), &options).await;
    let count = limit + 1;
    assert_eq!(rule, RefusedRule::Inputs { count, limit });
    assert!(rule.to_string().contains("101 inputs"), "{rule}");
}

/// The fee is held within the cap whatever the refund's size, the stated one
/// or the host's; and within the rate's bound whatever the cap.
#[tokio::test]
async fn the_fee_is_within_the_cap_whatever_the_size() {
    let cap = REFUND_FEE_CAP_SATS;
    assert_eq!(cap, 2_000);
    let refusal = |satoshis, bound| RefusedRule::Fee { satoshis, bound };
    let stated = RefundOptions::new();
    let (inputs, changes) = (REFUND_INPUTS_LIMIT, REFUND_CHANGE_OUTPUTS_LIMIT);
    let built = |fee| wide(inputs, changes, fee, &[]);
    assert_eq!(spent(built(cap), &stated).await.fee, cap);
    assert_eq!(
        refused(built(cap + 1), &stated).await,
        refusal(cap + 1, cap)
    );

    let hosts = RefundOptions::new().with_fee_cap(3_000);
    assert_eq!(spent(built(3_000), &hosts).await.fee, 3_000);
    assert_eq!(refused(built(3_001), &hosts).await, refusal(3_001, 3_000));
    let low = RefundOptions::new().with_fee_cap(FEE - 1);
    assert_eq!(refused(action(), &low).await, refusal(FEE, FEE - 1));

    // One coin and its change stay at 113, however high the cap.
    let high = RefundOptions::new().with_fee_cap(u64::MAX);
    assert_eq!(
        refused(wide(1, 1, 114, &[]), &high).await,
        refusal(114, 113)
    );
    // A high rate does not lift the cap.
    let rate = RefundOptions::new().with_fee_rate(u64::MAX);
    assert_eq!(
        refused(wide(1, 1, cap + 1, &[]), &rate).await,
        refusal(cap + 1, cap)
    );
}

/// Each change output the answer names is the handed transaction's output
/// at that index, at that amount, to the key of the derivation named.
#[tokio::test]
async fn each_change_output_is_named_with_its_derivation() {
    let options = RefundOptions::new().with_storage_charge_cap(1_000);
    let mut built = action();
    add_output(&mut built, charge(10));
    let mut second = built["outputs"][1].clone();
    second["satoshis"] = json!(5_000);
    second["derivationSuffix"] = json!("c2Vjb25k");
    add_output(&mut built, second);
    let mut storage = Storage::building(built);
    let Ok(sent) = run(&mut storage, &options).await else {
        panic!("not signed");
    };
    let handed = storage.handed.unwrap();
    let named = &sent.spend.change_outputs;
    let places: Vec<_> = named.iter().map(|c| (c.vout, c.satoshis)).collect();
    assert_eq!(places, [(1, CHANGE - 5_010), (3, 5_000)]);
    assert_eq!(sent.spend.change, CHANGE - 10);
    let key = "22".repeat(32);
    let own = PrivateKey::from_hex(&key).unwrap().public_key().to_hex();
    for change in named {
        let output = &handed.outputs()[change.vout as usize];
        assert_eq!(output.satoshis, Some(change.satoshis));
        let derived = expected_locking_script(
            &key,
            &own,
            &change.derivation_prefix,
            &change.derivation_suffix,
        );
        assert_eq!(
            hex::encode(output.locking_script.to_binary()),
            derived.unwrap()
        );
    }
}

/// An input whose source transaction `inputBeef` names by its id alone is
/// not signed: the rule names the input and the action is aborted, whether
/// or not the other sources are there.
#[tokio::test]
async fn a_source_named_by_its_id_alone_is_refused_by_its_input() {
    let mut built = action();
    let source = built["inputs"][0]["sourceTxid"].as_str().unwrap();
    let mut beef = Beef::new();
    beef.merge_txid_only(Txid::from_hex(source).unwrap());
    built["inputBeef"] = json!(beef.to_binary().unwrap());
    let options = RefundOptions::new();
    assert_eq!(
        refused(built, &options).await,
        RefusedRule::Input { vin: 0 }
    );

    let mut built = action();
    let id = "ab".repeat(32);
    let bytes: Vec<u8> = serde_json::from_value(built["inputBeef"].clone()).unwrap();
    let mut beef = Beef::from_binary(&bytes).unwrap();
    beef.merge_txid_only(Txid::from_hex(&id).unwrap());
    built["inputBeef"] = json!(beef.to_binary().unwrap());
    let mut second = built["inputs"][0].clone();
    second["vin"] = json!(1);
    second["sourceTxid"] = json!(id);
    built["inputs"].as_array_mut().unwrap().push(second);
    built["outputs"][1]["satoshis"] = json!(CHANGE + COIN);
    assert_eq!(
        refused(built, &options).await,
        RefusedRule::Input { vin: 1 }
    );
}

/// A storage server whose reply to `createAction` is not its verified
/// answer, naming the action `named`; its `abortAction` answers `aborts`.
struct Unverified {
    named: Option<&'static str>,
    aborts: Result<(), String>,
    calls: Vec<String>,
}

const NOT_VERIFIED: &str = "Transport error: storage reply is not the server's verified answer: x";

impl RefundStorage for Unverified {
    async fn create_action(&mut self, _args: Value) -> Result<Value, Refusal> {
        self.calls.push("createAction".into());
        Err(Refusal {
            text: NOT_VERIFIED.into(),
            data: None,
            unverified: self.named.map(str::to_string),
        })
    }

    async fn abort_action(&mut self, reference: &str) {
        self.calls.push(format!("abortAction {reference}"));
    }

    async fn try_abort_action(&mut self, reference: &str) -> Result<(), String> {
        self.abort_action(reference).await;
        self.aborts.clone()
    }

    async fn process_action(&mut self, _args: Value) -> Result<Value, String> {
        panic!("nothing is handed over")
    }

    async fn relinquish_output(&mut self, _output: &str) {
        panic!("nothing is handed over")
    }
}

/// A building answer that is not the server's verified one is the fault of
/// the call: its action is aborted, and nothing is signed.
#[tokio::test]
async fn an_answer_that_does_not_verify_is_aborted_and_not_signed() {
    let not_aborted = format!("{NOT_VERIFIED}; the action was not aborted: connection reset");
    for (named, aborts, text) in [
        (Some("ref"), Ok(()), NOT_VERIFIED),
        (
            Some("ref"),
            Err("connection reset".to_string()),
            not_aborted.as_str(),
        ),
        (None, Ok(()), NOT_VERIFIED),
    ] {
        let mut storage = Unverified {
            named,
            aborts,
            calls: Vec::new(),
        };
        let Err(err) = run(&mut storage, &RefundOptions::new()).await else {
            panic!("signed");
        };
        assert!(
            matches!(&err, RefundError::CreateAction(t) if t == text),
            "{err:?}"
        );
        assert_eq!(err.refused_action(), None);
        let aborted = named.map(|reference| format!("abortAction {reference}"));
        let calls: Vec<String> = std::iter::once("createAction".to_string())
            .chain(aborted)
            .collect();
        assert_eq!(storage.calls, calls);
    }
}

/// A storage server whose `abortAction` fails.
struct AbortFails(Storage);

impl RefundStorage for AbortFails {
    async fn create_action(&mut self, args: Value) -> Result<Value, Refusal> {
        self.0.create_action(args).await
    }

    async fn abort_action(&mut self, reference: &str) {
        self.0.abort_action(reference).await;
    }

    async fn try_abort_action(&mut self, reference: &str) -> Result<(), String> {
        self.0.abort_action(reference).await;
        Err("connection reset".into())
    }

    async fn process_action(&mut self, args: Value) -> Result<Value, String> {
        self.0.process_action(args).await
    }

    async fn relinquish_output(&mut self, output: &str) {
        self.0.relinquish_output(output).await;
    }
}

#[tokio::test]
async fn an_abort_that_fails_is_told_in_the_error() {
    let options = RefundOptions::new();
    let mut charged = action();
    add_output(&mut charged, charge(7));
    let mut storage = AbortFails(Storage::building(charged));
    let Err(err) = run(&mut storage, &options).await else {
        panic!("signed");
    };
    let refused = err.refused_action().unwrap();
    assert_eq!(refused.rule, commission(7, None));
    assert_eq!(refused.abort_error.as_deref(), Some("connection reset"));
    assert!(err.to_string().contains("connection reset"), "{err}");

    let mut unsignable = action();
    unsignable["inputs"][0]["derivationSuffix"] = json!("b3RoZXI=");
    let mut no_beef = action();
    no_beef["inputBeef"] = json!([1, 2, 3]);
    for built in [unsignable, no_beef] {
        let mut storage = AbortFails(Storage::building(built));
        let Err(err) = run(&mut storage, &options).await else {
            panic!("signed");
        };
        assert!(
            matches!(
                err,
                RefundError::Signing(_) | RefundError::BeefConstruction(_)
            ),
            "{err:?}"
        );
        assert!(err.to_string().contains("connection reset"), "{err}");
        assert!(storage.0.handed.is_none());
        assert_eq!(storage.0.calls, ["createAction", "abortAction ref"]);
    }

    // An action the server gave no reference for cannot be aborted.
    let mut unnamed = action();
    unnamed["outputs"][0]["satoshis"] = json!(ASKED + 1);
    unnamed["reference"] = Value::Null;
    let mut storage = Storage::building(unnamed);
    let Err(err) = run(&mut storage, &options).await else {
        panic!("signed");
    };
    let refused = err.refused_action().unwrap();
    assert_eq!(refused.rule, RefusedRule::AskedOutput);
    assert!(refused.abort_error.is_some());
}

/// A refusal is read back whole whatever words the server stated, and a
/// server's own refusal is not read as one.
#[test]
fn a_refused_action_is_read_from_the_clients_own_answer_alone() {
    for purpose in ["", "a \"charge\"", " [refused: {}]", "[[]] \\u005b \n"] {
        let refused = RefusedAction {
            rule: RefusedRule::Charge {
                satoshis: 5,
                purpose: purpose.into(),
                cap: Some(4),
            },
            abort_error: Some(purpose.into()),
        };
        let err = RefundError::from(refused.clone());
        assert!(matches!(err, RefundError::CreateAction(_)));
        assert_eq!(err.refused_action(), Some(refused.clone()));

        let RefundError::CreateAction(text) = err else {
            unreachable!()
        };
        let from_the_server = RefundError::CreateAction(format!("Transport error: {text}"));
        assert_eq!(from_the_server.refused_action(), None);
        assert_eq!(RefundError::Signing(text).refused_action(), None);
    }
}

/// The fee and the rest of a refund's outputs, read from the receipt the
/// calls without options return.
#[tokio::test]
async fn a_receipt_tells_its_fee_and_its_other_outputs() {
    let script = asked_script();
    let mut storage = Storage::building(action());
    let (txid, beef) = refund_from_coins(&mut storage, &wallet(), &script, ASKED, "r", &[])
        .await
        .unwrap();
    let mut receipt = RefundInfo {
        transaction: to_base64(&beef),
        derivation_prefix: "p".into(),
        derivation_suffix: "s".into(),
        sender_identity_key: String::new(),
        satoshis: ASKED,
        txid,
    };
    let expected = BesideRefund {
        fee: FEE,
        other_outputs: CHANGE,
    };
    assert_eq!(receipt.beside_refund(), Some(expected));
    receipt.transaction = String::new();
    assert_eq!(receipt.beside_refund(), None);
}

/// The calls a host names keep their arguments and answers, and
/// [`RefundError`] its variants: this match has no wildcard.
#[test]
fn the_refund_calls_keep_their_signatures() {
    fn answers<T, E>(call: impl std::future::Future<Output = Result<T, E>>) {
        drop(call);
    }
    answers::<RefundInfo, RefundError>(issue_refund("k", "c", 1, "d", "o", None));
    answers::<RefundInfo, RefundError>(issue_refund_with_derivation(
        "k", "c", 1, "d", "o", None, "p", "s",
    ));
    let options = RefundOptions::new();
    answers::<super::RefundWithSpend, RefundError>(issue_refund_with_options(
        "k", "c", 1, "d", None, "p", "s", &options,
    ));
    answers::<super::RefundWithSpend, RefundError>(issue_refund_with_spend(
        "k", "c", 1, "d", "o", None,
    ));
    let payment = PaymentOutpoint {
        txid: String::new(),
        vout: 0,
    };
    answers::<RefundInfo, PaymentRefundError>(issue_refund_from_payment(
        "k", "c", &payment, 2, 1, "d", "o", None,
    ));
    answers::<super::RefundWithSpend, PaymentRefundError>(issue_refund_from_payment_with_spend(
        "k", "c", &payment, 2, 1, "d", "o", None,
    ));
    let err = RefundError::CreateAction(String::new());
    match err {
        RefundError::KeyDerivation(_)
        | RefundError::CreateAction(_)
        | RefundError::Signing(_)
        | RefundError::ProcessAction(_)
        | RefundError::BeefConstruction(_) => {}
    }
}
