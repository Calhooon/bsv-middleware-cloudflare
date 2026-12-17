//! Payments for the node's-word tests, built as real BEEF: the shapes the
//! stack's coin-era vectors name, a spend of one coin by the subject under a
//! lock and an unlock of the test's choosing, and the node's word on that
//! spend by the library's own one-input door.
//!
//! Shared by `core/tests/node_word.rs` and the Worker kit
//! (`tests/workerd/src/lib.rs`), which builds the same payments inside the
//! Worker runtime.

#![allow(dead_code)]

use bsv_middleware_core::{expected_locking_script, ChainTip, HeaderService, MerkleRoot};
use bsv_middleware_core::{
    verify_brc29_payment_stream_with_limits, verify_brc29_script_payment_stream_with_limits,
    PaymentRefusal, ReaderRefusal, SliceSource, UnverifiableReason,
};
use bsv_middleware_core::{verify_brc29_payment_verified, PaymentVerdict};
use bsv_middleware_core::{ServiceError, VerifiedPayment};
use bsv_sdk::block::ChainParams;
use bsv_sdk::primitives::bsv::sighash::{
    compute_sighash_dispatched_for_signing, SighashParams, TxInput, TxOutput,
};
use bsv_sdk::primitives::{sha256d, to_var_int, PrivateKey};
use bsv_sdk::script::Word;
use bsv_sdk::transaction::{verify_input, InputRefusal, InputRules};
use bsv_sdk::wallet::ProtoWallet;
use std::cell::Cell;
use std::sync::Mutex;

pub const GENESIS: u32 = 620_538;
pub const CHRONICLE: u32 = 943_816;
/// The tip the stack's vectors name as now.
pub const NOW: u32 = 967_896;
/// Every coin's amount.
pub const SATS: u64 = 10_000;
pub const PRICE: u64 = 100;
pub const MTP: u32 = 1_700_000_000;

pub const SERVER_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000001";
pub const SENDER_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000002";

/// `OP_TRUE`: passes in every era a door runs.
pub const ANY_ERA: [u8; 1] = [0x51];
/// `OP_2 OP_2MUL OP_4 OP_EQUAL`: runs only for a coin after Chronicle.
pub const NEWER_ONLY: [u8; 4] = [0x52, 0x8d, 0x54, 0x87];
/// `OP_0 OP_IF OP_VERIF OP_ENDIF OP_1`: passes only for a coin after Genesis
/// and before Chronicle.
pub const OLDER_ONLY: [u8; 5] = [0x00, 0x63, 0x65, 0x68, 0x51];

pub fn sender() -> String {
    ProtoWallet::new(Some(PrivateKey::from_hex(SENDER_KEY).unwrap()))
        .identity_key()
        .to_hex()
}

pub fn server_script() -> Vec<u8> {
    hex::decode(expected_locking_script(SERVER_KEY, &sender(), "prefix", "suffix").unwrap())
        .unwrap()
}

fn signer() -> PrivateKey {
    PrivateKey::from_bytes(&[0x22; 32]).unwrap()
}

pub fn push(data: &[u8]) -> Vec<u8> {
    assert!(data.len() < 0x4c);
    let mut s = vec![data.len() as u8];
    s.extend_from_slice(data);
    s
}

/// `<key> OP_CHECKSIG`.
pub fn p2pk() -> Vec<u8> {
    let mut s = push(&signer().public_key().to_compressed());
    s.push(0xac);
    s
}

/// A raw transaction, every sequence final, lock time 0.
pub fn raw_tx(
    version: u32,
    inputs: &[([u8; 32], u32, Vec<u8>)],
    outputs: &[(u64, Vec<u8>)],
) -> Vec<u8> {
    let mut v = version.to_le_bytes().to_vec();
    v.extend(to_var_int(inputs.len() as u64));
    for (prev, vout, unlock) in inputs {
        v.extend_from_slice(prev);
        v.extend_from_slice(&vout.to_le_bytes());
        v.extend(to_var_int(unlock.len() as u64));
        v.extend_from_slice(unlock);
        v.extend_from_slice(&u32::MAX.to_le_bytes());
    }
    v.extend(to_var_int(outputs.len() as u64));
    for (sats, script) in outputs {
        v.extend_from_slice(&sats.to_le_bytes());
        v.extend(to_var_int(script.len() as u64));
        v.extend_from_slice(script);
    }
    v.extend_from_slice(&0u32.to_le_bytes());
    v
}

/// How the subject unlocks the coin.
#[derive(Clone, Debug)]
pub enum Unlock {
    /// No unlocking script.
    Empty,
    /// A signature of the subject's input 0 under `scope`, by the key
    /// [`p2pk`] names; `wrong`: over another digest, so it does not verify.
    Sign { scope: u32, wrong: bool },
}

/// The subject's spend of the coin.
#[derive(Clone, Debug)]
pub struct Spend {
    pub lock: Vec<u8>,
    pub version: u32,
    pub unlock: Unlock,
}

impl Spend {
    pub fn plain(lock: &[u8]) -> Self {
        Self {
            lock: lock.to_vec(),
            version: 1,
            unlock: Unlock::Empty,
        }
    }
}

/// One transaction of a shape: the creators of its inputs (a position in the
/// shape; a transaction with none spends a coin from outside the payment and
/// is proven), and the height of its proof, if it carries one.
#[derive(Clone, Debug)]
pub struct Tx {
    pub inputs: Vec<usize>,
    pub proven: Option<u32>,
}

impl Tx {
    pub fn proven(height: u32) -> Self {
        Self {
            inputs: Vec::new(),
            proven: Some(height),
        }
    }
    pub fn over(inputs: &[usize]) -> Self {
        Self {
            inputs: inputs.to_vec(),
            proven: None,
        }
    }
}

pub struct Built {
    /// The Atomic BEEF.
    pub bytes: Vec<u8>,
    /// The subject: one input spending the coin's output 0.
    pub subject: Vec<u8>,
    pub lock: Vec<u8>,
    /// Each BUMP's height and root (display hex).
    pub roots: Vec<(u32, String)>,
}

/// A one-leaf BUMP of `txid` at `height`: its root is the txid.
fn bump_of(height: u32, txid: [u8; 32]) -> Vec<u8> {
    let mut v = to_var_int(u64::from(height));
    v.extend_from_slice(&[1, 1, 0, 2]);
    v.extend_from_slice(&txid);
    v
}

fn display(id: [u8; 32]) -> String {
    let mut r = id;
    r.reverse();
    hex::encode(r)
}

/// An Atomic V2 BEEF of `shape`, every transaction's output 0 locked by
/// `ANY_ERA` but `coin`'s, locked by `spend.lock`; the subject spends
/// `coin`'s output 0 and pays the server at its output 0. Transactions are
/// written in the shape's order, the subject last.
pub fn build(shape: &[Tx], coin: usize, spend: &Spend) -> Built {
    let mut bumps: Vec<Vec<u8>> = Vec::new();
    let mut roots = Vec::new();
    let mut entries: Vec<Vec<u8>> = Vec::new();
    let mut ids: Vec<[u8; 32]> = Vec::new();
    for (k, t) in shape.iter().enumerate() {
        let inputs: Vec<([u8; 32], u32, Vec<u8>)> = if t.inputs.is_empty() {
            vec![([0xA0 + k as u8; 32], 0, Vec::new())]
        } else {
            t.inputs.iter().map(|p| (ids[*p], 0, Vec::new())).collect()
        };
        let out = if k == coin {
            spend.lock.clone()
        } else {
            ANY_ERA.to_vec()
        };
        // A second output keeps every transaction off 64 bytes.
        let raw = raw_tx(1, &inputs, &[(SATS, out), (0, ANY_ERA.to_vec())]);
        let id = sha256d(&raw);
        let mut entry = Vec::new();
        match t.proven {
            Some(h) => {
                bumps.push(bump_of(h, id));
                roots.push((h, display(id)));
                entry.push(1);
                entry.extend(to_var_int(bumps.len() as u64 - 1));
            }
            None => entry.push(0),
        }
        entry.extend_from_slice(&raw);
        entries.push(entry);
        ids.push(id);
    }
    let outputs = [(PRICE, server_script())];
    let unlock = match spend.unlock {
        Unlock::Empty => Vec::new(),
        Unlock::Sign { scope, wrong } => {
            let inputs = [TxInput {
                txid: ids[coin],
                output_index: 0,
                script: Vec::new(),
                sequence: u32::MAX,
            }];
            let outs = [TxOutput {
                satoshis: PRICE,
                script: server_script(),
            }];
            let mut digest = compute_sighash_dispatched_for_signing(&SighashParams {
                version: spend.version as i32,
                inputs: &inputs,
                outputs: &outs,
                locktime: 0,
                input_index: 0,
                subscript: &spend.lock,
                satoshis: SATS,
                scope,
            });
            if wrong {
                digest = sha256d(&digest);
            }
            let mut der = signer().sign(&digest).unwrap().to_der();
            der.push(scope as u8);
            push(&der)
        }
    };
    let subject = raw_tx(spend.version, &[(ids[coin], 0, unlock)], &outputs);
    let mut beef = 0xEFBE_0002u32.to_le_bytes().to_vec();
    beef.extend(to_var_int(bumps.len() as u64));
    for b in &bumps {
        beef.extend_from_slice(b);
    }
    beef.extend(to_var_int(entries.len() as u64 + 1));
    for e in &entries {
        beef.extend_from_slice(e);
    }
    beef.push(0);
    beef.extend_from_slice(&subject);
    let mut bytes = 0x0101_0101u32.to_le_bytes().to_vec();
    bytes.extend_from_slice(&sha256d(&subject));
    bytes.extend_from_slice(&beef);
    Built {
        bytes,
        subject,
        lock: spend.lock.clone(),
        roots,
    }
}

/// Headers that hold every root a payment proves, and a tip.
pub struct Headers {
    pub roots: Vec<(u32, String)>,
    pub tip: Option<u32>,
}

impl HeaderService for Headers {
    async fn mining_tip(&self) -> Result<Option<ChainTip>, ServiceError> {
        Ok(self.tip.map(|h| ChainTip::new(h, MTP)))
    }

    async fn merkle_root(&self, height: u32) -> Result<Option<MerkleRoot>, ServiceError> {
        Ok(self
            .roots
            .iter()
            .find(|(h, _)| *h == height)
            .map(|(_, r)| MerkleRoot::new(r.clone())))
    }
}

/// The exported check on `b`, its headers holding every root it proves and
/// the tip `tip`.
pub async fn check(b: &Built, tip: Option<u32>) -> Result<VerifiedPayment, PaymentVerdict> {
    check_against(b, b.roots.clone(), tip).await
}

/// A payment whose one proof is at 950,000, its coin locked by a script
/// that stores past the memory budget only where Chronicle's OP_2MUL runs:
/// in the era that proof's height gives.
pub fn past_the_budget_in_its_proofs_era() -> Built {
    let mut lock = vec![0x51, 0x8d];
    for _ in 0..20 {
        lock.extend_from_slice(&[0x76, 0x7e]);
    }
    lock.extend_from_slice(&[0x75, 0x51]);
    build(&[Tx::proven(950_000)], 0, &Spend::plain(&lock))
}

/// The exported check on `b`, its headers carrying another root at each
/// height it proves: no proof of `b` is confirmed.
pub async fn check_unconfirmed(
    b: &Built,
    tip: Option<u32>,
) -> Result<VerifiedPayment, PaymentVerdict> {
    let roots = b.roots.iter().map(|(h, _)| (*h, "00".repeat(32))).collect();
    check_against(b, roots, tip).await
}

async fn check_against(
    b: &Built,
    roots: Vec<(u32, String)>,
    tip: Option<u32>,
) -> Result<VerifiedPayment, PaymentVerdict> {
    every_door(&b.bytes, 0, PRICE, &roots, Ok(tip), None).await
}

/// A header source answering `roots` and `tip` (`Ok(Some(h))` a tip at `h`,
/// `Ok(None)` no tip named, `Err(())` no answer), writing down every
/// question asked of it, in order.
pub struct Recorder {
    pub roots: Vec<(u32, String)>,
    pub tip: Result<Option<u32>, ()>,
    pub asked: Mutex<Vec<String>>,
}

impl Recorder {
    pub fn new(roots: &[(u32, String)], tip: Result<Option<u32>, ()>) -> Self {
        Self {
            roots: roots.to_vec(),
            tip,
            asked: Mutex::new(Vec::new()),
        }
    }
    fn note(&self, question: String) {
        self.asked.lock().unwrap().push(question);
    }
    pub fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
    fn tip(&self) -> Result<Option<u32>, ServiceError> {
        self.tip
            .map_err(|()| ServiceError::new("the tip is not answered"))
    }
}

impl HeaderService for Recorder {
    async fn mining_tip(&self) -> Result<Option<ChainTip>, ServiceError> {
        self.note("tip".into());
        Ok(self.tip()?.map(|h| ChainTip::new(h, MTP)))
    }

    async fn merkle_root(&self, height: u32) -> Result<Option<MerkleRoot>, ServiceError> {
        self.note(format!("root {height}"));
        Ok(self
            .roots
            .iter()
            .find(|(h, _)| *h == height)
            .map(|(_, r)| MerkleRoot::new(r.clone())))
    }

    fn chain_params(&self) -> ChainParams {
        self.note("chain".into());
        ChainParams::mainnet()
    }

    async fn tip_height(&self) -> Result<Option<u32>, ServiceError> {
        self.note("tip height".into());
        self.tip()
    }
}

thread_local! {
    /// Payments this thread has run through every door: what a test reads
    /// to count them.
    pub static DOORS_COMPARED: Cell<usize> = const { Cell::new(0) };
}

/// Not the server's script: what the script door is given as another.
pub const ANOTHER_SCRIPT: &str = "006a0b6e6f7420746865207365727665720000";

/// The payment `bytes` through every door of the full check, each with a
/// header source of its own answering `roots` and `tip`: the door that
/// takes a slice and the server's key, the widest door that takes a source
/// and the key, and the door that takes the expected script (given the
/// script the key derives, in either case, and given another). Asserted:
/// the key doors and the script door answer the same word and ask the same
/// questions in the same order; the script door's typed value renders to
/// its word, and every word that carries a reader's value as text comes
/// with it; given another script, the script door answers the wrong script
/// wherever the key door read the output as paying, asking no header, and
/// elsewhere the key door's word. `work_limit` is the host's work bound.
/// The slice door's answer is returned.
pub async fn every_door(
    bytes: &[u8],
    output_index: usize,
    required: u64,
    roots: &[(u32, String)],
    tip: Result<Option<u32>, ()>,
    work_limit: Option<u64>,
) -> Result<VerifiedPayment, PaymentVerdict> {
    let sender = sender();
    let script = expected_locking_script(SERVER_KEY, &sender, "prefix", "suffix").unwrap();
    let slice = Recorder::new(roots, tip);
    let by_slice = verify_brc29_payment_verified(
        SERVER_KEY,
        &sender,
        "prefix",
        "suffix",
        bytes,
        output_index,
        required,
        Some(&slice),
        work_limit,
    )
    .await
    .expect("the server's key derives");
    let keyed = Recorder::new(roots, tip);
    let by_key = verify_brc29_payment_stream_with_limits(
        SERVER_KEY,
        &sender,
        "prefix",
        "suffix",
        &mut SliceSource::new(bytes),
        output_index,
        required,
        Some(&keyed),
        work_limit,
        None,
        None,
    )
    .await
    .expect("the server's key derives");
    assert_eq!(by_slice, by_key, "the slice door and the source door");
    assert_eq!(
        slice.asked(),
        keyed.asked(),
        "the questions of the two key doors"
    );
    for given in [script.clone(), script.to_uppercase()] {
        let scripted = Recorder::new(roots, tip);
        let by_script =
            script_door(bytes, &given, output_index, required, &scripted, work_limit).await;
        assert_eq!(
            by_script.clone().map_err(|r| r.verdict),
            by_key,
            "the script door and the key door"
        );
        assert_eq!(scripted.asked(), keyed.asked(), "the questions, in order");
        if let Err(refusal) = &by_script {
            typed_renders(refusal);
        }
    }
    let other = Recorder::new(roots, tip);
    let by_other = script_door(
        bytes,
        ANOTHER_SCRIPT,
        output_index,
        required,
        &other,
        work_limit,
    )
    .await
    .map_err(|r| r.verdict);
    // The key door read the output as paying wherever it asked a header or
    // answered a word that follows the output's.
    let paid = !keyed.asked().is_empty()
        || matches!(
            by_key,
            Ok(_) | Err(PaymentVerdict::Underpaid { .. }) | Err(PaymentVerdict::WrongScript { .. })
        );
    match &by_other {
        Err(PaymentVerdict::WrongScript { expected, actual }) => {
            assert_eq!(expected, ANOTHER_SCRIPT);
            if by_key.is_ok() {
                assert_eq!(*actual, script, "the server's script was paid");
            }
            assert!(other.asked().is_empty(), "no header for a wrong script");
        }
        word => {
            assert!(!paid, "another script on a paying output: {word:?}");
            assert_eq!(*word, by_key, "a word before the output's");
            assert_eq!(other.asked(), keyed.asked());
        }
    }
    if paid {
        assert!(matches!(by_other, Err(PaymentVerdict::WrongScript { .. })));
    }
    DOORS_COMPARED.with(|n| n.set(n.get() + 1));
    by_slice
}

#[allow(clippy::result_large_err)]
async fn script_door(
    bytes: &[u8],
    script: &str,
    output_index: usize,
    required: u64,
    service: &Recorder,
    work_limit: Option<u64>,
) -> Result<VerifiedPayment, PaymentRefusal> {
    verify_brc29_script_payment_stream_with_limits(
        script,
        &mut SliceSource::new(bytes),
        output_index,
        required,
        Some(service),
        work_limit,
        None,
        None,
    )
    .await
    .expect("a slice is no fault")
}

thread_local! {
    /// The typed values this thread has seen beside a word, by kind.
    pub static TYPED_SEEN: std::cell::RefCell<Vec<&'static str>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// The script door's typed value renders to its word, and a word that
/// carries one of the reader's values as text comes with it.
pub fn typed_renders(refusal: &PaymentRefusal) {
    match &refusal.typed {
        Some(typed) => {
            assert_eq!(
                refusal.verdict,
                PaymentVerdict::Unverifiable {
                    reason: typed.reason()
                },
                "the word is its typed value's rendering"
            );
            let kind = match typed {
                ReaderRefusal::Invalid(_) => "Invalid",
                ReaderRefusal::Spend { .. } => "Spend",
                ReaderRefusal::EveryEra { .. } => "EveryEra",
                ReaderRefusal::Context { .. } => "Context",
                ReaderRefusal::Memory { .. } => "Memory",
                ReaderRefusal::NotJudged { .. } => "NotJudged",
                _ => "other",
            };
            TYPED_SEEN.with(|seen| seen.borrow_mut().push(kind));
        }
        None => assert!(
            !matches!(
                &refusal.verdict,
                PaymentVerdict::Unverifiable {
                    reason: UnverifiableReason::InvalidBeef { .. }
                        | UnverifiableReason::SpendRefused { .. }
                        | UnverifiableReason::MiningContextUnavailable { .. }
                        | UnverifiableReason::MemoryNotJudged { .. }
                        | UnverifiableReason::WorkNotJudged { .. }
                }
            ),
            "a reader's word with no typed value: {:?}",
            refusal.verdict
        ),
    }
}

/// The node's word on the subject's spend: the coin at its true height
/// `coin_height` (`None`: not mined, the node's tip plus one), the spend at
/// the node's tip plus one, the standard word, by the library's one-input
/// door.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node {
    Pass,
    Fail,
    /// The library judges nothing: its cause.
    NotJudged(String),
}

pub fn node(b: &Built, coin_height: Option<u32>, node_tip: u32) -> Node {
    let chain = ChainParams::mainnet();
    let spend = node_tip + 1;
    let word = match chain.word_for_input(
        Word::Standard,
        Some(spend),
        Some(coin_height.unwrap_or(spend)),
    ) {
        Ok(word) => word,
        Err(cause) => return Node::NotJudged(format!("{cause:?}")),
    };
    let rules = InputRules::under(word).unwrap();
    match verify_input(&b.lock, SATS, &b.subject, 0, &rules) {
        Ok(_) => Node::Pass,
        Err(InputRefusal::Invalid(_)) => Node::Fail,
        Err(e) => Node::NotJudged(format!("{e:?}")),
    }
}

/// A spend whose verdict a rule of the node's word decides, over a coin
/// proven at `coin`; `want` is what the check should answer.
pub struct NodeRule {
    pub name: &'static str,
    pub spend: Spend,
    pub coin: u32,
    pub want: &'static str,
}

/// The rules of the node's word that decide a spend by the era or the
/// forks, both directions, each as one spend of a proven coin.
pub fn node_word_rules() -> Vec<NodeRule> {
    let mut nullfail = p2pk();
    nullfail.push(0x91); // OP_NOT
    vec![
        NodeRule {
            name: "a failed signature check left true (NULLFAIL)",
            spend: Spend {
                lock: nullfail,
                version: 1,
                unlock: Unlock::Sign {
                    scope: 0x41,
                    wrong: true,
                },
            },
            coin: 950_000,
            want: "refused",
        },
        NodeRule {
            name: "a signature without the fork id",
            spend: Spend {
                lock: p2pk(),
                version: 1,
                unlock: Unlock::Sign {
                    scope: 0x01,
                    wrong: false,
                },
            },
            coin: 950_000,
            want: "refused",
        },
        NodeRule {
            name: "an upgradable NOP",
            spend: Spend::plain(&[0xb0, 0x51]),
            coin: 950_000,
            want: "refused",
        },
        NodeRule {
            name: "a Chronicle opcode on a coin before Chronicle",
            spend: Spend::plain(&NEWER_ONLY),
            coin: 900_000,
            want: "refused",
        },
        NodeRule {
            name: "a coin before Genesis",
            spend: Spend::plain(&ANY_ERA),
            coin: 600_000,
            want: "not judged (beforeGenesis)",
        },
        NodeRule {
            name: "the Chronicle hash type at version 1",
            spend: Spend {
                lock: p2pk(),
                version: 1,
                unlock: Unlock::Sign {
                    scope: 0x61,
                    wrong: false,
                },
            },
            coin: 950_000,
            want: "taken",
        },
        NodeRule {
            name: "a right shift by more than INT_MAX",
            // OP_1 <2^31> OP_RSHIFTNUM OP_NOT
            spend: Spend::plain(&[0x51, 0x05, 0x00, 0x00, 0x00, 0x80, 0x00, 0xb7, 0x91]),
            coin: 950_000,
            want: "refused",
        },
        NodeRule {
            name: "OP_VERIF in a branch not run, on a coin before Chronicle",
            spend: Spend::plain(&OLDER_ONLY),
            coin: 900_000,
            want: "taken",
        },
    ]
}

/// The two locks the eras read differently, each on an unproven coin whose
/// creator spends a coin proven at `proven`: (name, lock, proven, want).
pub fn era_locks() -> Vec<(&'static str, Vec<u8>, u32, &'static str)> {
    vec![
        (
            "newer-only over a coin proven before Chronicle",
            NEWER_ONLY.to_vec(),
            900_000,
            "not judged (coinEraUnsettled)",
        ),
        (
            "newer-only over a coin proven after Chronicle",
            NEWER_ONLY.to_vec(),
            950_000,
            "taken",
        ),
        (
            "older-only over a coin proven before Chronicle",
            OLDER_ONLY.to_vec(),
            900_000,
            "not judged (coinEraUnsettled)",
        ),
        (
            "older-only over a coin proven after Chronicle",
            OLDER_ONLY.to_vec(),
            950_000,
            "refused",
        ),
    ]
}

/// The stack's coin-era vectors (ten rows), as their JSON.
pub const VECTORS: &str = include_str!("../fixtures/coin-era-vectors.json");

/// A lock that passes under exactly the eras of `judgment` a door runs.
pub fn lock_for(judgment: &[&str]) -> Option<Vec<u8>> {
    let ag = judgment.contains(&"after_genesis");
    let ac = judgment.contains(&"after_chronicle");
    match (ag, ac) {
        (true, true) => Some(ANY_ERA.to_vec()),
        (false, true) => Some(NEWER_ONLY.to_vec()),
        (true, false) => Some(OLDER_ONLY.to_vec()),
        _ => None,
    }
}

/// The row's verdict in this test's words.
pub fn row_verdict(row: &serde_json::Value) -> String {
    let v = &row["rule_verdict"];
    match v["verdict"].as_str().unwrap() {
        "not_judged" => format!(
            "not judged ({})",
            match v["cause"].as_str().unwrap() {
                "eras_differ" => "coinEraUnsettled",
                "before_genesis" => "beforeGenesis",
                other => other,
            }
        ),
        other => other.to_string(),
    }
}

/// A row's shape, coin, lock and the door's tip; `None` where the row
/// cannot be built as a payment this check reads (its ancestry has no
/// checked height: every payment here ends at a proof whose root is
/// checked).
pub fn row_payment(row: &serde_json::Value) -> Option<(Built, Option<u32>)> {
    let shape: Vec<Tx> = row["beef"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| Tx {
            inputs: t["inputs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| i.as_u64().map(|p| p as usize))
                .collect::<Option<Vec<_>>>()
                .unwrap_or_default(),
            proven: t["checked_height"].as_u64().map(|h| h as u32),
        })
        .collect();
    if shape.iter().all(|t| t.proven.is_none()) {
        return None;
    }
    let judgment: Vec<&str> = row["judgment"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e.as_str().unwrap())
        .collect();
    let lock = lock_for(&judgment)?;
    let coin = row["coin"].as_u64().unwrap() as usize;
    let tip = row["door_tip"].as_u64().map(|t| t as u32);
    Some((build(&shape, coin, &Spend::plain(&lock)), tip))
}

/// The check's answer in this test's words: the typed answer's code, and
/// a NOT JUDGED's cause.
pub fn class(answer: &Result<VerifiedPayment, PaymentVerdict>) -> String {
    match answer {
        Ok(_) => "taken".into(),
        Err(PaymentVerdict::RootMismatch { .. }) => "root mismatch".into(),
        Err(PaymentVerdict::Unverifiable { reason }) => match reason.node_answer() {
            Some(a) if a.code == "ERR_SPEND_REFUSED" => "refused".into(),
            Some(a) if a.code == "ERR_NOT_JUDGED" => {
                format!("not judged ({})", a.cause.unwrap_or("?"))
            }
            Some(a) => a.code.to_string(),
            None => format!("{reason:?}"),
        },
        Err(other) => format!("{other:?}"),
    }
}
