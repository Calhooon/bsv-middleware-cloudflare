//! A refund from the server's own coins, over a stand-in storage server that
//! answers `createAction` with the action a test gives it: what the client
//! signs, and what it aborts. These tests name no item newer than the refund
//! calls themselves; those of the host's cap and fee rate are
//! `coins_options_tests`.

use super::payment::{RefundStorage, Refusal};
use super::{refund_from_coins, RefundError};
use bsv_middleware_core::brc29::expected_locking_script;
use bsv_middleware_core::refund::refund_locking_script;
use bsv_sdk::primitives::PrivateKey;
use bsv_sdk::script::{LockingScript, UnlockingScript};
use bsv_sdk::transaction::{Beef, MerklePath, Transaction, TransactionInput, TransactionOutput};
use bsv_sdk::wallet::ProtoWallet;
use serde_json::{json, Value};

const SERVER_KEY: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const CLIENT_KEY: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const COIN_PREFIX: &str = "Y29pbiBwcmVmaXg=";
const COIN_SUFFIX: &str = "Y29pbiBzdWZmaXg=";
const CHANGE_PREFIX: &str = "c2VydmVy";
const CHANGE_SUFFIX: &str = "Y2hhbmdl";

/// The coin the refund spends, the refund asked, the fee and the change of
/// the action the stand-in builds.
pub(super) const COIN: u64 = 100_000;
pub(super) const ASKED: u64 = 600;
pub(super) const FEE: u64 = 23;
pub(super) const CHANGE: u64 = COIN - ASKED - FEE;

/// A script that is no key of the server's nor the client's.
pub(super) const ANOTHER_SCRIPT: &str = "76a914000102030405060708090a0b0c0d0e0f1011121388ac";

fn identity(key: &str) -> String {
    PrivateKey::from_hex(key).unwrap().public_key().to_hex()
}

pub(super) fn wallet() -> ProtoWallet {
    ProtoWallet::new(Some(PrivateKey::from_hex(SERVER_KEY).unwrap()))
}

/// The script (hex) of the refund asked.
pub(super) fn asked_script() -> String {
    refund_locking_script(&wallet(), &identity(CLIENT_KEY), "p", "s").unwrap()
}

/// The script (hex) of the wallet's own key for the change's derivation.
fn change_script() -> String {
    let own = identity(SERVER_KEY);
    expected_locking_script(SERVER_KEY, &own, CHANGE_PREFIX, CHANGE_SUFFIX).unwrap()
}

/// A mined transaction whose output 0 is a coin of `satoshis` the client
/// paid the server, its script, and the BEEF (bytes) that carries it.
fn coin(satoshis: u64) -> (String, String, Vec<u8>) {
    let client = identity(CLIENT_KEY);
    let script = expected_locking_script(SERVER_KEY, &client, COIN_PREFIX, COIN_SUFFIX).unwrap();
    let mut tx = Transaction::new();
    let mut input = TransactionInput::new(bsv_sdk::Txid::from_hex(&"00".repeat(32)).unwrap(), 0);
    input.set_unlocking_script(UnlockingScript::new());
    tx.add_input(input).unwrap();
    let lock = LockingScript::from_hex(&script).unwrap();
    tx.add_output(TransactionOutput::new(satoshis, lock))
        .unwrap();
    let txid = tx.id();
    let proof = MerklePath::from_coinbase_txid(bsv_sdk::Txid::from_hex(&txid).unwrap(), 800_000);
    let mut beef = Beef::new();
    let bump = beef.merge_bump(proof);
    beef.merge_raw_tx(tx.to_binary(), Some(bump)).unwrap();
    (txid, script, beef.to_binary().unwrap())
}

/// The action of a refund of [`ASKED`] from one coin of [`COIN`], with the
/// rest as the wallet's change.
pub(super) fn action() -> Value {
    let (txid, script, beef) = coin(COIN);
    json!({
        "reference": "ref", "version": 1, "lockTime": 0,
        "derivationPrefix": CHANGE_PREFIX,
        "inputs": [{
            "vin": 0, "sourceTxid": txid, "sourceVout": 0,
            "sourceSatoshis": COIN, "sourceLockingScript": script,
            "unlockingScriptLength": 106, "providedBy": "storage", "type": "P2PKH",
            "derivationPrefix": COIN_PREFIX, "derivationSuffix": COIN_SUFFIX,
            "senderIdentityKey": identity(CLIENT_KEY),
        }],
        "outputs": [
            {
                "vout": 0, "satoshis": ASKED, "lockingScript": asked_script(),
                "providedBy": "you", "purpose": null, "derivationSuffix": null,
            },
            {
                "vout": 1, "satoshis": CHANGE, "lockingScript": "",
                "providedBy": "storage", "purpose": "change",
                "derivationSuffix": CHANGE_SUFFIX,
            },
        ],
        "inputBeef": beef,
    })
}

/// Adds `output` to `action`, its satoshis taken from the change.
pub(super) fn add_output(action: &mut Value, output: Value) {
    let satoshis = output["satoshis"].as_u64().unwrap();
    let change = action["outputs"][1]["satoshis"].as_u64().unwrap();
    action["outputs"][1]["satoshis"] = json!(change - satoshis);
    action["outputs"].as_array_mut().unwrap().push(output);
}

/// A charge of the storage server's, as it states one.
pub(super) fn charge(satoshis: u64) -> Value {
    json!({
        "satoshis": satoshis, "lockingScript": ANOTHER_SCRIPT,
        "providedBy": "storage", "purpose": "storage-commission",
    })
}

/// A stand-in storage server: it answers `createAction` with `action`,
/// takes what is handed over, and keeps every call.
pub(super) struct Storage {
    pub(super) action: Value,
    pub(super) calls: Vec<String>,
    /// The signed refund handed over.
    pub(super) handed: Option<Transaction>,
}

impl Storage {
    pub(super) fn building(action: Value) -> Self {
        Self {
            action,
            calls: Vec::new(),
            handed: None,
        }
    }
}

impl RefundStorage for Storage {
    async fn create_action(&mut self, _args: Value) -> Result<Value, Refusal> {
        self.calls.push("createAction".into());
        Ok(self.action.clone())
    }

    async fn abort_action(&mut self, reference: &str) {
        self.calls.push(format!("abortAction {reference}"));
    }

    async fn process_action(&mut self, args: Value) -> Result<Value, String> {
        self.calls.push("processAction".into());
        let raw: Vec<u8> = serde_json::from_value(args["rawTx"].clone()).unwrap();
        self.handed = Some(Transaction::from_binary(&raw).unwrap());
        Ok(json!({"sendWithResults": [{"txid": args["txid"], "status": "sending"}]}))
    }

    async fn relinquish_output(&mut self, _output: &str) {
        self.calls.push("relinquishOutput".into());
    }
}

/// The refund's steps over `storage`.
async fn run(storage: &mut Storage) -> Result<(String, Vec<u8>), RefundError> {
    refund_from_coins(storage, &wallet(), &asked_script(), ASKED, "r", &[]).await
}

/// `action` is signed and handed over: the transaction's outputs, as
/// (satoshis, script).
async fn signed(action: Value) -> Vec<(u64, String)> {
    let mut storage = Storage::building(action);
    run(&mut storage).await.unwrap();
    assert_eq!(
        storage.calls,
        ["createAction", "processAction", "relinquishOutput"]
    );
    let handed = storage.handed.unwrap();
    let outputs = handed.outputs().iter();
    outputs
        .map(|o| {
            let script = hex::encode(o.locking_script.to_binary());
            (o.satoshis.unwrap(), script)
        })
        .collect()
}

/// `action` is not signed: it is aborted, nothing is handed over, and the
/// answer is a [`RefundError::CreateAction`], whose text this returns.
async fn not_signed(action: Value) -> String {
    let mut storage = Storage::building(action);
    let answer = run(&mut storage).await;
    assert!(storage.handed.is_none(), "{answer:?}");
    assert_eq!(storage.calls, ["createAction", "abortAction ref"]);
    match answer {
        Err(RefundError::CreateAction(text)) => text,
        other => panic!("{other:?}"),
    }
}

/// The refund asked and the wallet's own change are signed and handed over,
/// the change's script the client's own derivation, whether the server
/// leaves it to the client or states it.
#[tokio::test]
async fn a_refund_with_the_wallets_own_change_is_signed() {
    let expected = [(ASKED, asked_script()), (CHANGE, change_script())];
    assert_eq!(signed(action()).await, expected);

    let mut stated = action();
    stated["outputs"][1]["lockingScript"] = json!(change_script());
    assert_eq!(signed(stated).await, expected);
}

#[tokio::test]
async fn a_built_refund_carries_only_the_outputs_asked_and_the_wallets_change() {
    for (provided_by, purpose) in [
        (json!("you"), Value::Null),
        (json!("storage"), Value::Null),
        (Value::Null, json!("refund")),
    ] {
        let mut built = action();
        let output = json!({
            "satoshis": 5_000, "lockingScript": ANOTHER_SCRIPT,
            "providedBy": provided_by, "purpose": purpose,
        });
        add_output(&mut built, output);
        let text = not_signed(built).await;
        assert!(text.contains("output 2 (5000 satoshis)"), "{text}");
    }
}

#[tokio::test]
async fn the_output_asked_is_signed_at_its_amount() {
    for satoshis in [ASKED - 1, ASKED + 1, 0] {
        let mut built = action();
        built["outputs"][0]["satoshis"] = json!(satoshis);
        built["outputs"][1]["satoshis"] = json!(COIN - FEE - satoshis);
        not_signed(built).await;
    }
}

#[tokio::test]
async fn the_output_asked_is_signed_at_its_script() {
    for script in [ANOTHER_SCRIPT.to_string(), change_script()] {
        let mut built = action();
        built["outputs"][0]["lockingScript"] = json!(script);
        not_signed(built).await;
    }
}

#[tokio::test]
async fn the_output_asked_is_there_once() {
    let mut absent = action();
    absent["outputs"].as_array_mut().unwrap().remove(0);
    absent["outputs"][0]["satoshis"] = json!(COIN - FEE);
    not_signed(absent).await;

    let mut twice = action();
    let again = twice["outputs"][0].clone();
    add_output(&mut twice, again);
    not_signed(twice).await;
}

#[tokio::test]
async fn change_pays_a_script_the_wallet_derives() {
    let mut built = action();
    built["outputs"][1]["lockingScript"] = json!(ANOTHER_SCRIPT);
    let text = not_signed(built).await;
    assert!(text.contains("output 1"), "{text}");

    // The derivation named is the one compared.
    let mut built = action();
    built["outputs"][1]["lockingScript"] = json!(change_script());
    built["outputs"][1]["derivationSuffix"] = json!("b3RoZXI=");
    not_signed(built).await;
}

/// One coin and two outputs are held to 113 satoshis, the stated bound at
/// 500 satoshis per 1,000 bytes; the stand-in's own fee is 23.
#[tokio::test]
async fn the_fee_is_within_the_stated_bound() {
    let mut at_the_bound = action();
    at_the_bound["outputs"][1]["satoshis"] = json!(COIN - ASKED - 113);
    assert_eq!(signed(at_the_bound).await[1].0, COIN - ASKED - 113);

    for fee in [114, 10_000] {
        let mut built = action();
        built["outputs"][1]["satoshis"] = json!(COIN - ASKED - fee);
        let text = not_signed(built).await;
        assert!(text.contains(&format!("{fee} satoshis")), "{text}");
        assert!(text.contains("113"), "{text}");
    }
}

#[tokio::test]
async fn the_inputs_cover_the_outputs() {
    let mut built = action();
    built["outputs"][1]["satoshis"] = json!(COIN);
    not_signed(built).await;
}

#[tokio::test]
async fn a_charge_is_refused_where_the_host_set_no_cap() {
    for satoshis in [1, 1_000] {
        let mut built = action();
        add_output(&mut built, charge(satoshis));
        let text = not_signed(built).await;
        assert!(text.contains(&format!("{satoshis} satoshis")), "{text}");
        assert!(text.contains("storage-commission"), "{text}");
    }
}

#[tokio::test]
async fn an_inputs_amount_and_script_are_its_source_transactions() {
    // The amount stated, with the change that would follow from it.
    for (stated, change) in [(COIN - 1_000, CHANGE - 1_000), (COIN + 1_000, CHANGE)] {
        let mut built = action();
        built["inputs"][0]["sourceSatoshis"] = json!(stated);
        built["outputs"][1]["satoshis"] = json!(change);
        not_signed(built).await;
    }

    let mut built = action();
    built["inputs"][0]["sourceLockingScript"] = json!(ANOTHER_SCRIPT);
    not_signed(built).await;

    let mut built = action();
    built["inputs"][0]["sourceVout"] = json!(1);
    not_signed(built).await;

    // The BEEF carries another transaction than the one named.
    let mut built = action();
    built["inputBeef"] = json!(coin(COIN + 1).2);
    not_signed(built).await;
}

#[tokio::test]
async fn an_input_is_there_once() {
    let mut built = action();
    let again = built["inputs"][0].clone();
    built["inputs"].as_array_mut().unwrap().push(again);
    built["outputs"][1]["satoshis"] = json!(CHANGE + COIN);
    not_signed(built).await;
}

/// A signing that fails (here an input under a derivation that is not its
/// coin's) aborts the action, and nothing is handed over.
#[tokio::test]
async fn a_failed_signing_aborts_the_action() {
    let mut built = action();
    built["inputs"][0]["derivationSuffix"] = json!("b3RoZXI=");
    let mut storage = Storage::building(built);
    let err = run(&mut storage).await.unwrap_err();
    assert!(matches!(err, RefundError::Signing(_)), "{err:?}");
    assert!(storage.handed.is_none());
    assert_eq!(storage.calls, ["createAction", "abortAction ref"]);
}
