//! The payment check's cases, the stack's coin-era rows and the check's
//! properties, run through a host's own door (feature `conformance`).
//!
//! Every payment here is a real Atomic BEEF built with the library, but the
//! two written with no Atomic prefix that a door refuses for it. A
//! [`Case`] carries what a door needs: the bytes, the output index, the
//! price, the expected locking script (and the key it is derived from, for
//! a door that takes the key), the roots the header source confirms, the
//! tip and the chain. A door answers a [`Class`]. [`run`] runs every case
//! and row and properties (i) and (ii) through one door and reports each
//! answer beside the one wanted; [`every_form`] runs the property over every
//! form of bundle the library's reader admits.
//!
//! ```no_run
//! # async fn host() {
//! use bsv_middleware_core::conformance::payment::{self, class_of, Case};
//! use bsv_middleware_core::verify_brc29_script_payment_stream_with_limits as door;
//! use bsv_middleware_core::SliceSource;
//!
//! let report = payment::run(|case: Case| async move {
//!     let headers = case.headers();
//!     let answer = door(
//!         &case.expected_script,
//!         &mut SliceSource::new(&case.bytes),
//!         case.output_index,
//!         case.price,
//!         Some(&headers),
//!         None,
//!         None,
//!         None,
//!     )
//!     .await
//!     .expect("a slice is no fault");
//!     class_of(&answer.map_err(|r| r.verdict))
//! })
//! .await;
//! assert!(report.wrong().is_empty(), "{}", report.table());
//! # }
//! ```
//!
//! The node's side of each case is the library's one-input door under the
//! standard word at the coin's true height ([`node`]).

use std::fmt;
use std::future::Future;

use bsv_sdk::block::ChainParams;
use bsv_sdk::primitives::bsv::sighash::{
    compute_sighash_dispatched_for_signing, SighashParams, TxInput, TxOutput,
};
use bsv_sdk::primitives::{sha256d, to_var_int, PrivateKey};
use bsv_sdk::script::Word;
use bsv_sdk::transaction::{verify_input, InputRefusal, InputRules};
use bsv_sdk::wallet::ProtoWallet;

use crate::coin_era;
use crate::header_service::{ChainTip, HeaderService, MerkleRoot, ServiceError};
use crate::node_word::SPEND_REFUSED_CODE;
use crate::verdict::{PaymentVerdict, UnverifiableReason, VerifiedPayment};

mod forms;
mod own_proof;
pub use forms::{every_form, Difference, FormReport, EVERY_FORM_SEED};

/// Genesis's activation height on mainnet.
pub const GENESIS: u32 = 620_538;
/// Chronicle's activation height on mainnet.
pub const CHRONICLE: u32 = 943_816;
/// The tip the stack's rows name as now.
pub const NOW: u32 = 967_896;
/// Every coin's amount.
pub const SATS: u64 = 10_000;
/// The price every case asks.
pub const PRICE: u64 = 100;
/// The tip's median time past.
pub const MTP: u32 = 1_700_000_000;

/// The server's key every case's script is derived from.
pub const SERVER_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000001";
/// The sender's key.
pub const SENDER_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000002";
/// The derivation prefix of every case.
pub const PREFIX: &str = "prefix";
/// The derivation suffix of every case.
pub const SUFFIX: &str = "suffix";

/// `OP_TRUE`: passes in every era a door runs.
pub const ANY_ERA: [u8; 1] = [0x51];
/// `OP_2 OP_2MUL OP_4 OP_EQUAL`: runs only for a coin after Chronicle.
pub const NEWER_ONLY: [u8; 4] = [0x52, 0x8d, 0x54, 0x87];
/// `OP_0 OP_IF OP_VERIF OP_ENDIF OP_1`: passes only for a coin after Genesis
/// and before Chronicle.
pub const OLDER_ONLY: [u8; 5] = [0x00, 0x63, 0x65, 0x68, 0x51];

/// The stack's coin-era rows (ten), as their JSON.
pub const VECTORS: &str = include_str!("../../conformance/coin-era-vectors.json");

/// The sender's identity key (hex).
#[must_use]
pub fn sender() -> String {
    ProtoWallet::new(Some(
        PrivateKey::from_hex(SENDER_KEY).expect("the sender's key"),
    ))
    .identity_key()
    .to_hex()
}

/// The script every case pays, in hex: what the server's key derives.
#[must_use]
pub fn expected_script() -> String {
    crate::expected_locking_script(SERVER_KEY, &sender(), PREFIX, SUFFIX)
        .expect("the server's key derives")
}

/// The script every case pays.
#[must_use]
pub fn server_script() -> Vec<u8> {
    hex::decode(expected_script()).expect("hex")
}

fn signer() -> PrivateKey {
    PrivateKey::from_bytes(&[0x22; 32]).expect("a key")
}

/// A push of `data` (shorter than 76 bytes).
#[must_use]
pub fn push(data: &[u8]) -> Vec<u8> {
    assert!(data.len() < 0x4c);
    let mut s = vec![data.len() as u8];
    s.extend_from_slice(data);
    s
}

/// `<key> OP_CHECKSIG`.
#[must_use]
pub fn p2pk() -> Vec<u8> {
    let mut s = push(&signer().public_key().to_compressed());
    s.push(0xac);
    s
}

/// One input: the spent transaction (wire order), its output, the
/// unlocking script.
pub type Input = ([u8; 32], u32, Vec<u8>);

/// A raw transaction, every sequence final, lock time 0.
#[must_use]
pub fn raw_tx(version: u32, inputs: &[Input], outputs: &[(u64, Vec<u8>)]) -> Vec<u8> {
    raw_tx_at(version, inputs, outputs, 0)
}

/// The sequence of every input of a transaction with `lock_time`: final at
/// 0, else one below final, so the lock time is in force.
fn sequence(lock_time: u32) -> u32 {
    if lock_time == 0 {
        u32::MAX
    } else {
        u32::MAX - 1
    }
}

fn raw_tx_at(
    version: u32,
    inputs: &[Input],
    outputs: &[(u64, Vec<u8>)],
    lock_time: u32,
) -> Vec<u8> {
    let mut v = version.to_le_bytes().to_vec();
    v.extend(to_var_int(inputs.len() as u64));
    for (prev, vout, unlock) in inputs {
        v.extend_from_slice(prev);
        v.extend_from_slice(&vout.to_le_bytes());
        v.extend(to_var_int(unlock.len() as u64));
        v.extend_from_slice(unlock);
        v.extend_from_slice(&sequence(lock_time).to_le_bytes());
    }
    v.extend(to_var_int(outputs.len() as u64));
    for (sats, script) in outputs {
        v.extend_from_slice(&sats.to_le_bytes());
        v.extend(to_var_int(script.len() as u64));
        v.extend_from_slice(script);
    }
    v.extend_from_slice(&lock_time.to_le_bytes());
    v
}

/// How the subject unlocks the coin.
#[derive(Clone, Debug)]
pub enum Unlock {
    /// No unlocking script.
    Empty,
    /// A signature of the subject's input 0 under `scope`, by the key
    /// [`p2pk`] names; `wrong`: over another digest, so it does not verify.
    Sign {
        /// The signature's hash type.
        scope: u32,
        /// Signed over another digest.
        wrong: bool,
    },
}

/// The subject's spend of the coin.
#[derive(Clone, Debug)]
pub struct Spend {
    /// The coin's locking script.
    pub lock: Vec<u8>,
    /// The subject's version.
    pub version: u32,
    /// The subject's unlocking script.
    pub unlock: Unlock,
    /// The subject's lock time (its input's sequence one below final where
    /// it is not 0).
    pub lock_time: u32,
}

impl Spend {
    /// A spend of a coin locked by `lock` with no unlocking script.
    #[must_use]
    pub fn plain(lock: &[u8]) -> Self {
        Self {
            lock: lock.to_vec(),
            version: 1,
            unlock: Unlock::Empty,
            lock_time: 0,
        }
    }
}

/// One transaction of a shape: the creators of its inputs (a position in the
/// shape; a transaction with none spends a coin from outside the payment and
/// is proven), and the height of its proof, if it carries one.
#[derive(Clone, Debug)]
pub struct Tx {
    /// The positions of its inputs' creators.
    pub inputs: Vec<usize>,
    /// Its proof's height.
    pub proven: Option<u32>,
}

impl Tx {
    /// A transaction proven at `height`.
    #[must_use]
    pub fn proven(height: u32) -> Self {
        Self {
            inputs: Vec::new(),
            proven: Some(height),
        }
    }
    /// An unproven transaction over `inputs`.
    #[must_use]
    pub fn over(inputs: &[usize]) -> Self {
        Self {
            inputs: inputs.to_vec(),
            proven: None,
        }
    }
}

/// A payment built.
#[derive(Clone, Debug)]
pub struct Built {
    /// The Atomic BEEF.
    pub bytes: Vec<u8>,
    /// The subject: one input spending the coin's output 0.
    pub subject: Vec<u8>,
    /// The coin's lock.
    pub lock: Vec<u8>,
    /// Each BUMP's height and root (display hex).
    pub roots: Vec<(u32, String)>,
}

impl Built {
    /// This payment as a case: paying [`PRICE`] at output 0, its header
    /// source confirming every root it proves, the tip `tip`, mainnet.
    #[must_use]
    pub fn case(&self, name: impl Into<String>, tip: Option<u32>) -> Case {
        Case {
            name: name.into(),
            bytes: self.bytes.clone(),
            output_index: 0,
            price: PRICE,
            expected_script: expected_script(),
            roots: self.roots.clone(),
            tip,
            chain: ChainParams::mainnet(),
        }
    }
}

/// A one-leaf BUMP of `txid` at `height`: its root is the txid.
pub(crate) fn bump_of(height: u32, txid: [u8; 32]) -> Vec<u8> {
    let mut v = to_var_int(u64::from(height));
    v.extend_from_slice(&[1, 1, 0, 2]);
    v.extend_from_slice(&txid);
    v
}

pub(crate) fn display(id: [u8; 32]) -> String {
    let mut r = id;
    r.reverse();
    hex::encode(r)
}

/// An Atomic V2 BEEF of `shape`, every transaction's output 0 locked by
/// [`ANY_ERA`] but `coin`'s, locked by `spend.lock`; the subject spends
/// `coin`'s output 0 and pays the server at its output 0. Transactions are
/// written in the shape's order, the subject last.
#[must_use]
pub fn build(shape: &[Tx], coin: usize, spend: &Spend) -> Built {
    let mut bumps: Vec<Vec<u8>> = Vec::new();
    let mut roots = Vec::new();
    let mut entries: Vec<Vec<u8>> = Vec::new();
    let mut ids: Vec<[u8; 32]> = Vec::new();
    for (k, t) in shape.iter().enumerate() {
        let inputs: Vec<Input> = if t.inputs.is_empty() {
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
                sequence: sequence(spend.lock_time),
            }];
            let outs = [TxOutput {
                satoshis: PRICE,
                script: server_script(),
            }];
            let mut digest = compute_sighash_dispatched_for_signing(&SighashParams {
                version: spend.version as i32,
                inputs: &inputs,
                outputs: &outs,
                locktime: spend.lock_time,
                input_index: 0,
                subscript: &spend.lock,
                satoshis: SATS,
                scope,
            });
            if wrong {
                digest = sha256d(&digest);
            }
            let mut der = signer().sign(&digest).expect("signs").to_der();
            der.push(scope as u8);
            push(&der)
        }
    };
    let subject = raw_tx_at(
        spend.version,
        &[(ids[coin], 0, unlock)],
        &outputs,
        spend.lock_time,
    );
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

/// A payment whose one proof is at 950,000, its coin locked by a script
/// that stores past the memory budget only where Chronicle's OP_2MUL runs:
/// in the era that proof's height gives.
#[must_use]
pub fn past_the_budget_in_its_proofs_era() -> Built {
    let mut lock = vec![0x51, 0x8d];
    for _ in 0..20 {
        lock.extend_from_slice(&[0x76, 0x7e]);
    }
    lock.extend_from_slice(&[0x75, 0x51]);
    build(&[Tx::proven(950_000)], 0, &Spend::plain(&lock))
}

// =============================================================================
// A case, its header source, its class
// =============================================================================

/// One payment as a door takes it.
#[derive(Clone, Debug)]
pub struct Case {
    /// What the case holds, in words.
    pub name: String,
    /// The payment's bytes.
    pub bytes: Vec<u8>,
    /// The paying output's index.
    pub output_index: usize,
    /// The price.
    pub price: u64,
    /// The locking script the payment must pay (hex): what [`SERVER_KEY`]
    /// derives for [`sender`], [`PREFIX`] and [`SUFFIX`], for a door that
    /// takes the key.
    pub expected_script: String,
    /// The roots the header source confirms: `(height, root)`, display hex.
    /// At any other height it has no header (a lookup that fails).
    pub roots: Vec<(u32, String)>,
    /// The tip the header source names (its median time [`MTP`]); `None`:
    /// it names none.
    pub tip: Option<u32>,
    /// The chain's parameters the header source names.
    pub chain: ChainParams,
}

impl Case {
    /// The case's header source as this crate's [`HeaderService`]: a host
    /// with a header trait of its own builds its own from [`Case::roots`],
    /// [`Case::tip`] and [`Case::chain`].
    #[must_use]
    pub fn headers(&self) -> CaseHeaders {
        CaseHeaders {
            roots: self.roots.clone(),
            tip: self.tip,
            chain: self.chain.clone(),
        }
    }
}

/// A case's header source ([`Case::headers`]).
#[derive(Clone, Debug)]
pub struct CaseHeaders {
    roots: Vec<(u32, String)>,
    tip: Option<u32>,
    chain: ChainParams,
}

impl HeaderService for CaseHeaders {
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

    fn chain_params(&self) -> ChainParams {
        self.chain.clone()
    }
}

/// A door's answer, as the cases read it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Class {
    /// Verified: the payment's transaction (display hex).
    Taken {
        /// The transaction the door verified.
        txid: String,
    },
    /// A refusal under the node's word: its code on the wire
    /// ([`SPEND_REFUSED_CODE`], [`crate::node_word::NOT_FINAL_CODE`],
    /// [`crate::node_word::IMMATURE_COINBASE_CODE`]).
    Refused {
        /// The code.
        code: String,
    },
    /// Not judged: its cause on the wire.
    NotJudged {
        /// The cause.
        cause: String,
    },
    /// A proof's root the header source does not carry.
    RootMismatch,
    /// A root the header source could not answer for.
    HeaderLookupFailed,
    /// Any other answer, by its name (a wrong script, an underpayment, a
    /// refusal of the bytes, ...).
    Other(String),
}

impl fmt::Display for Class {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Class::Taken { .. } => f.write_str("taken"),
            Class::Refused { code } if code == SPEND_REFUSED_CODE => f.write_str("refused"),
            Class::Refused { code } => f.write_str(code),
            Class::NotJudged { cause } => write!(f, "not judged ({cause})"),
            Class::RootMismatch => f.write_str("root mismatch"),
            Class::HeaderLookupFailed => f.write_str("header lookup failed"),
            Class::Other(name) => f.write_str(name),
        }
    }
}

/// The name of a value's variant, from its `Debug`.
fn variant(debug: &str) -> String {
    debug
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .next()
        .unwrap_or_default()
        .to_string()
}

/// The class of this crate's answer: what a host on this crate's doors
/// hands back from its closure.
#[must_use]
pub fn class_of(answer: &Result<VerifiedPayment, PaymentVerdict>) -> Class {
    match answer {
        Ok(v) => Class::Taken {
            txid: v.txid.clone(),
        },
        Err(PaymentVerdict::RootMismatch { .. }) => Class::RootMismatch,
        Err(PaymentVerdict::Unverifiable {
            reason: UnverifiableReason::HeaderLookupFailed { .. },
        }) => Class::HeaderLookupFailed,
        Err(PaymentVerdict::Unverifiable { reason }) => match reason.node_answer() {
            Some(a) if a.is_not_judged() => Class::NotJudged {
                cause: a.cause.unwrap_or(crate::node_word::OTHER).to_string(),
            },
            Some(a) => Class::Refused {
                code: a.code.to_string(),
            },
            None => Class::Other(variant(&format!("{reason:?}"))),
        },
        Err(other) => Class::Other(variant(&format!("{other:?}"))),
    }
}

// =============================================================================
// The node's word
// =============================================================================

/// The node's word on the subject's spend, by the library's one-input door.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node {
    /// The spend passes.
    Pass,
    /// The spend fails.
    Fail,
    /// The library judges nothing: its cause.
    NotJudged(String),
}

/// The node's word on `b`'s subject's spend: the coin at its true height
/// `coin_height` (`None`: not mined, the node's tip plus one), the spend at
/// the node's tip plus one, the standard word.
#[must_use]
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
    let rules = InputRules::under(word).expect("the standard word's rules");
    match verify_input(&b.lock, SATS, &b.subject, 0, &rules) {
        Ok(_) => Node::Pass,
        Err(InputRefusal::Invalid(_)) => Node::Fail,
        Err(e) => Node::NotJudged(format!("{e:?}")),
    }
}

/// The node's word in the cases' words.
fn node_says(n: &Node) -> String {
    match n {
        Node::Pass => "taken".into(),
        Node::Fail => "refused".into(),
        Node::NotJudged(c) if c.starts_with("PreGenesis") => "not judged (beforeGenesis)".into(),
        Node::NotJudged(c) => format!("not judged ({c})"),
    }
}

/// A spend whose verdict a rule of the node's word decides, over a coin
/// proven at `coin`; `want` is what the check should answer.
#[derive(Clone, Debug)]
pub struct NodeRule {
    /// The rule.
    pub name: &'static str,
    /// The spend.
    pub spend: Spend,
    /// The coin's proven height.
    pub coin: u32,
    /// The answer wanted.
    pub want: &'static str,
}

/// The rules of the node's word that decide a spend by the era or the
/// forks, both directions, each as one spend of a proven coin.
#[must_use]
pub fn node_word_rules() -> Vec<NodeRule> {
    let mut nullfail = p2pk();
    nullfail.push(0x91); // OP_NOT
    let signed = |lock: Vec<u8>, scope: u32, wrong: bool| Spend {
        lock,
        version: 1,
        unlock: Unlock::Sign { scope, wrong },
        lock_time: 0,
    };
    vec![
        NodeRule {
            name: "a failed signature check left true (NULLFAIL)",
            spend: signed(nullfail, 0x41, true),
            coin: 950_000,
            want: "refused",
        },
        NodeRule {
            name: "a signature without the fork id",
            spend: signed(p2pk(), 0x01, false),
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
            spend: signed(p2pk(), 0x61, false),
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
#[must_use]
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

/// A lock that passes under exactly the eras of `judgment` a door runs.
#[must_use]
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

/// A row's verdict in the cases' words.
#[must_use]
pub fn row_verdict(row: &serde_json::Value) -> String {
    let v = &row["rule_verdict"];
    match v["verdict"].as_str().unwrap_or_default() {
        "not_judged" => format!(
            "not judged ({})",
            match v["cause"].as_str().unwrap_or_default() {
                "eras_differ" => coin_era::COIN_ERA_UNSETTLED,
                "before_genesis" => crate::node_word::BEFORE_GENESIS,
                other => other,
            }
        ),
        other => other.to_string(),
    }
}

/// A row's shape (one [`Tx`] per entry of its `beef`).
fn row_shape(row: &serde_json::Value) -> Vec<Tx> {
    row["beef"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .map(|t| Tx {
            inputs: t["inputs"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default()
                .iter()
                .map(|i| i.as_u64().map(|p| p as usize))
                .collect::<Option<Vec<_>>>()
                .unwrap_or_default(),
            proven: t["checked_height"].as_u64().map(|h| h as u32),
        })
        .collect()
}

fn row_strings<'a>(row: &'a serde_json::Value, key: &str) -> Vec<&'a str> {
    row[key]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect()
}

/// A row's payment with the subject's spend `spend` of its coin, and the
/// door's tip; `None` where the row cannot be built as a payment this check
/// reads (its ancestry has no checked height: every payment here ends at a
/// proof whose root is checked).
#[must_use]
pub fn row_payment_with(row: &serde_json::Value, spend: &Spend) -> Option<(Built, Option<u32>)> {
    let shape = row_shape(row);
    if shape.iter().all(|t| t.proven.is_none()) {
        return None;
    }
    let coin = row["coin"].as_u64()? as usize;
    let tip = row["door_tip"].as_u64().map(|t| t as u32);
    Some((build(&shape, coin, spend), tip))
}

/// A row's payment, its coin locked by a lock that passes under exactly the
/// eras of the row's `judgment`, and the door's tip.
#[must_use]
pub fn row_payment(row: &serde_json::Value) -> Option<(Built, Option<u32>)> {
    let lock = lock_for(&row_strings(row, "judgment"))?;
    row_payment_with(row, &Spend::plain(&lock))
}

/// The spend height a row names; where its file gives none, the rule's own
/// [`coin_era::spend_height`] of the row's tip and its highest checked
/// height.
#[must_use]
pub fn row_spend_height(row: &serde_json::Value) -> u32 {
    match row["spend_height"].as_u64() {
        Some(h) => h as u32,
        None => coin_era::spend_height(
            row["door_tip"].as_u64().map(|t| t as u32),
            row_shape(row).iter().filter_map(|t| t.proven).max(),
            &ChainParams::mainnet(),
        ),
    }
}

// =============================================================================
// The runner
// =============================================================================

/// One case's answer beside the one wanted.
#[derive(Clone, Debug)]
pub struct Outcome {
    /// `rule`, `lock`, `row`, `root`, `form`, `own proof`, `settled` (property (i)),
    /// `unsettled` (property (ii)) or `found`.
    pub group: &'static str,
    /// The case.
    pub name: String,
    /// The door's answer.
    pub got: Class,
    /// The answer wanted, in words.
    pub want: String,
    /// Whether the answer is the one wanted.
    pub holds: bool,
}

/// Every case's answer through one door.
#[derive(Clone, Debug, Default)]
pub struct Report {
    /// Each case, in the order run.
    pub outcomes: Vec<Outcome>,
    /// What the kit did not run, and why.
    pub notes: Vec<String>,
}

impl Report {
    /// The cases whose answer is not the one wanted.
    #[must_use]
    pub fn wrong(&self) -> Vec<&Outcome> {
        self.outcomes.iter().filter(|o| !o.holds).collect()
    }

    /// How many cases of `group` ran.
    #[must_use]
    pub fn count(&self, group: &str) -> usize {
        self.outcomes.iter().filter(|o| o.group == group).count()
    }

    /// The report as a table: group, case, answer, wanted.
    #[must_use]
    pub fn table(&self) -> String {
        let mut t = String::from("| group | case | answer | wanted |\n|---|---|---|---|\n");
        // The table's first words on its own terms.
        let terms = "\"the node\" in this table is bsv-rs's verifier under the node's standard rules; no node is asked";
        for o in &self.outcomes {
            t.push_str(&format!(
                "| {} | {} | {} | {} |{}\n",
                o.group,
                o.name,
                o.got,
                o.want,
                if o.holds { "" } else { " WRONG" }
            ));
        }
        t.push_str(&format!("note: {terms}\n"));
        for n in &self.notes {
            t.push_str(&format!("note: {n}\n"));
        }
        t
    }

    fn push(&mut self, group: &'static str, name: String, got: Class, want: String) {
        let holds = got.to_string() == want;
        self.outcomes.push(Outcome {
            group,
            name,
            got,
            want,
            holds,
        });
    }
}

/// Every case, row and property (i) and (ii) through `door`: a [`Case`] to
/// the door's [`Class`].
///
/// - `rule`: each rule of the node's word that decides a spend by the era
///   or the forks ([`node_word_rules`]), its coin proven, at [`NOW`];
/// - `lock`: the two locks the eras read differently on an unproven coin
///   ([`era_locks`]);
/// - `row`: the stack's ten coin-era rows ([`VECTORS`]): each row's
///   verdict; the eras its coin is read under (a lock that passes after
///   Chronicle only: taken where it is read after Chronicle alone, refused
///   where before it alone, not judged where both); and the spend height
///   the check judges at (the subject's lock time one below the row's
///   spend height is final, at it not final);
/// - `root`: a proof's root the header source does not carry, carries, and
///   cannot answer for;
/// - `form`: a payment this check takes as Atomic BEEF, written with no
///   Atomic prefix (V1 and V2): `NotAtomic`, the payer's to send again, never
///   judged; and a payment whose proven parent is given by its id alone:
///   not judged (`other`), never refused and never taken;
/// - `own proof`: a refusal of a transaction the payment's own proofs show is
///   mined, itself or by one that rests on it: not judged (`other`); one of
///   an output that pays a script hash: refused where every height the
///   transaction can have is at or past Genesis, else not judged
///   (`beforeGenesis`); and the neighbours of each;
/// - `settled`, property (i): where the coin's era is settled (a proven
///   coin on both sides of each activation, the tip on both sides of
///   Chronicle), the door's answer is the node's word;
/// - `unsettled`, property (ii): over every true height a coin whose
///   creator the payment does not prove can have, the door takes where
///   every height passes, refuses where every height fails, and where they
///   differ judges nothing (`coinEraUnsettled`).
/// - `found`: forms the property over every form has drawn, judged again:
///   a spend above every proof the payment carries.
pub async fn run<D, F>(mut door: D) -> Report
where
    D: FnMut(Case) -> F,
    F: Future<Output = Class>,
{
    let mut report = Report::default();
    for d in node_word_rules() {
        let b = build(&[Tx::proven(d.coin)], 0, &d.spend);
        let got = door(b.case(d.name, Some(NOW))).await;
        report.push("rule", d.name.into(), got, d.want.into());
    }
    for (name, lock, proven, want) in era_locks() {
        let b = build(
            &[Tx::proven(proven), Tx::over(&[0])],
            1,
            &Spend::plain(&lock),
        );
        let got = door(b.case(name, Some(NOW))).await;
        report.push("lock", name.into(), got, want.into());
    }
    rows(&mut door, &mut report).await;
    let b = past_the_budget_in_its_proofs_era();
    let mut other_roots = b.case("a proof's root the header source does not carry", Some(NOW));
    other_roots.roots = b.roots.iter().map(|(h, _)| (*h, "00".repeat(32))).collect();
    let name = other_roots.name.clone();
    let got = door(other_roots).await;
    report.push("root", name, got, "root mismatch".into());
    let name = "the same payment, its root carried: its era's memory budget";
    let got = door(b.case(name, Some(NOW))).await;
    report.push("root", name.into(), got, "not judged (memoryBudget)".into());
    let mut unanswered = b.case(
        "a proof's root the header source cannot answer for",
        Some(NOW),
    );
    unanswered.roots.clear();
    let name = unanswered.name.clone();
    let got = door(unanswered).await;
    report.push("root", name, got, "header lookup failed".into());
    written_forms(&mut door, &mut report).await;
    own_proof::own_proofs(&mut door, &mut report).await;
    settled_eras(&mut door, &mut report).await;
    unsettled_eras(&mut door, &mut report).await;
    forms::found(&mut door, &mut report).await;
    report
}

/// A payment as BEEF `version` (1 or 2) with no Atomic prefix.
#[must_use]
pub fn with_no_prefix(b: &Built, version: u8) -> Vec<u8> {
    use bsv_sdk::transaction::{Beef, ATOMIC_BEEF, BEEF_V1, BEEF_V2};
    let beef = Beef::from_binary(&b.bytes).expect("a built payment reads");
    let version = if version == 1 { BEEF_V1 } else { BEEF_V2 };
    let mut bytes = version.to_le_bytes().to_vec();
    bytes.extend(to_var_int(beef.bumps().len() as u64));
    for bump in beef.bumps() {
        bytes.extend(bump.to_binary().expect("a built proof writes"));
    }
    bytes.extend(to_var_int(beef.txs().len() as u64));
    for entry in beef.txs() {
        let raw = entry.tx().expect("written in full").to_binary();
        let named: Vec<u8> = entry
            .bump_index()
            .map(|i| to_var_int(i as u64))
            .unwrap_or_default();
        let proven = [u8::from(!named.is_empty())];
        if version == BEEF_V1 {
            bytes.extend([&raw[..], &proven, &named].concat());
        } else {
            bytes.extend([&proven[..], &named, &raw].concat());
        }
    }
    debug_assert!(!bytes.starts_with(&ATOMIC_BEEF.to_le_bytes()));
    bytes
}

/// A payment over one coin proven at 950,000, its proof carried and its
/// creator given by its id alone.
#[must_use]
pub fn over_a_parent_by_id_alone() -> Built {
    let mut b = build(&[Tx::proven(950_000)], 0, &Spend::plain(&ANY_ERA));
    let parent = &b.subject[5..37];
    let mut bytes = 0x0101_0101u32.to_le_bytes().to_vec();
    bytes.extend_from_slice(&sha256d(&b.subject));
    bytes.extend_from_slice(&0xEFBE_0002u32.to_le_bytes());
    bytes.push(1);
    bytes.extend(bump_of(950_000, parent.try_into().expect("a txid")));
    bytes.extend_from_slice(&[2, 2]);
    bytes.extend_from_slice(parent);
    bytes.push(0);
    bytes.extend_from_slice(&b.subject);
    b.bytes = bytes;
    b
}

/// The forms a payment is written in that are not judged as payments: no
/// Atomic prefix, and a parent by its id alone.
async fn written_forms<D, F>(door: &mut D, report: &mut Report)
where
    D: FnMut(Case) -> F,
    F: Future<Output = Class>,
{
    let b = build(&[Tx::proven(950_000)], 0, &Spend::plain(&ANY_ERA));
    for version in [1, 2] {
        let name = format!("BEEF V{version} with no Atomic prefix");
        let mut case = b.case(name.clone(), Some(NOW));
        case.bytes = with_no_prefix(&b, version);
        let got = door(case).await;
        report.push("form", name, got, forms::NOT_ATOMIC.into());
    }
    let name = "a proven parent given by its id alone";
    let got = door(over_a_parent_by_id_alone().case(name, Some(NOW))).await;
    report.push("form", name.into(), got, "not judged (other)".into());
}

/// The stack's ten rows: each row's verdict, the eras its coin is read
/// under, and the spend height judged at.
async fn rows<D, F>(door: &mut D, report: &mut Report)
where
    D: FnMut(Case) -> F,
    F: Future<Output = Class>,
{
    let file: serde_json::Value = serde_json::from_str(VECTORS).expect("the rows' JSON");
    let rows = file["rows"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    assert_eq!(rows.len(), 10, "the stack's ten rows");
    for row in rows {
        let name = row["name"].as_str().unwrap_or_default();
        let Some((b, tip)) = row_payment(row) else {
            report.notes.push(format!(
                "row {name}: not a payment this check reads (no checked height in its ancestry)"
            ));
            continue;
        };
        let got = door(b.case(name, tip)).await;
        report.push("row", format!("{name}: verdict"), got, row_verdict(row));
        // The eras the coin is read under: a lock that passes after
        // Chronicle alone.
        let readings = row_strings(row, "readings");
        let before_genesis = readings.contains(&"before_genesis");
        let want = if before_genesis {
            "not judged (beforeGenesis)"
        } else {
            match (
                readings.contains(&"after_genesis"),
                readings.contains(&"after_chronicle"),
            ) {
                (false, true) => "taken",
                (true, false) => "refused",
                _ => "not judged (coinEraUnsettled)",
            }
        };
        if let Some((b, tip)) = row_payment_with(row, &Spend::plain(&NEWER_ONLY)) {
            let got = door(b.case(name, tip)).await;
            report.push(
                "row",
                format!("{name}: read under {readings:?}"),
                got,
                want.into(),
            );
        }
        // The spend height: a lock time is final below the spend's height.
        // A row whose coin can lie before Genesis is not judged before the
        // subject's lock time is read.
        let spend = row_spend_height(row);
        for (lock_time, final_) in [(spend - 1, true), (spend, false)] {
            let timed = Spend {
                lock_time,
                ..Spend::plain(&ANY_ERA)
            };
            let Some((b, tip)) = row_payment_with(row, &timed) else {
                continue;
            };
            let want = match (before_genesis, final_) {
                (true, _) => "not judged (beforeGenesis)",
                (false, true) => "taken",
                (false, false) => crate::node_word::NOT_FINAL_CODE,
            };
            let got = door(b.case(name, tip)).await;
            report.push(
                "row",
                format!("{name}: spend height {spend}, lock time {lock_time}"),
                got,
                want.into(),
            );
        }
    }
}

/// Property (i): every rule of [`node_word_rules`], its coin proven on both
/// sides of each activation, the tip on both sides of Chronicle: where the
/// coin's era is settled, the door's answer is the node's word; a coin
/// proven before Genesis is not judged.
async fn settled_eras<D, F>(door: &mut D, report: &mut Report)
where
    D: FnMut(Case) -> F,
    F: Future<Output = Class>,
{
    let coins = [GENESIS - 1, GENESIS, CHRONICLE - 1, CHRONICLE];
    let tips = [CHRONICLE - 2, CHRONICLE - 1, NOW];
    for d in node_word_rules() {
        for coin in coins {
            for tip in tips {
                let b = build(&[Tx::proven(coin)], 0, &d.spend);
                // The spend is above the coin's proof: the node's tip is no
                // lower than the coin's height.
                // A coin proven before Genesis is not judged at this check.
                let want = if coin < GENESIS {
                    "not judged (beforeGenesis)".into()
                } else {
                    node_says(&node(&b, Some(coin), tip.max(coin)))
                };
                let name = format!("{} coin {coin} tip {tip}", d.name);
                let got = door(b.case(name.clone(), Some(tip))).await;
                report.push("settled", name, got, want);
            }
        }
    }
}

/// Every lock the cases name: the rules' spends and the era locks.
fn every_spend() -> Vec<(String, Spend)> {
    let mut all: Vec<(String, Spend)> = node_word_rules()
        .into_iter()
        .map(|d| (d.name.to_string(), d.spend))
        .collect();
    for (name, lock) in [
        ("newer-only", NEWER_ONLY.to_vec()),
        ("older-only", OLDER_ONLY.to_vec()),
        ("any era", ANY_ERA.to_vec()),
    ] {
        all.push((name.to_string(), Spend::plain(&lock)));
    }
    all
}

/// Property (ii): a coin whose creator the payment does not prove, over a
/// coin proven at a floor, for every true height the coin can have (the
/// floor, each activation inside the interval, the spend): the door takes
/// where every reading passes, refuses where every one fails, and judges
/// nothing where they differ or whose floor lies before Genesis.
async fn unsettled_eras<D, F>(door: &mut D, report: &mut Report)
where
    D: FnMut(Case) -> F,
    F: Future<Output = Class>,
{
    let floors = [
        GENESIS - 1,
        GENESIS,
        900_000,
        CHRONICLE - 1,
        CHRONICLE,
        950_000,
    ];
    let tips = [CHRONICLE - 2, CHRONICLE + 5, NOW];
    for (name, spend) in every_spend() {
        for floor in floors {
            for tip in tips.into_iter().filter(|t| *t >= floor) {
                let b = build(&[Tx::proven(floor), Tx::over(&[0])], 1, &spend);
                let ceiling = tip + 1;
                let mut trues: Vec<u32> = [floor, floor + 1, GENESIS - 1, GENESIS]
                    .into_iter()
                    .chain([CHRONICLE - 1, CHRONICLE, ceiling])
                    .filter(|t| (floor..=ceiling).contains(t))
                    .collect();
                trues.sort_unstable();
                trues.dedup();
                let nodes: Vec<Node> = trues.iter().map(|t| node(&b, Some(*t), tip)).collect();
                let case = format!("{name} floor {floor} tip {tip}");
                let got = door(b.case(case.clone(), Some(tip))).await;
                let want = if floor < GENESIS {
                    "not judged (beforeGenesis)"
                } else if nodes.iter().all(|n| *n == Node::Pass) {
                    "taken"
                } else if nodes.iter().all(|n| *n == Node::Fail) {
                    "refused"
                } else {
                    "not judged (coinEraUnsettled)"
                };
                report.push("unsettled", case, got, want.into());
            }
        }
    }
}
