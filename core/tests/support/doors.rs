//! The payment check's doors side by side, for the core's own tests: the
//! door that takes a slice and the server's key, the widest door that takes
//! a source and the key, and the door that takes the expected script, each
//! with a header source of its own that writes down every question asked.
//! The cases these doors are run over are the crate's conformance kit
//! (`bsv_middleware_core::conformance::payment`); none is written here.
//!
//! Shared by `core/tests/node_word.rs` and `core/tests/payment_subject_read.rs`.

#![allow(dead_code)]

use bsv_middleware_core::{expected_locking_script, ChainTip, HeaderService, MerkleRoot};
use bsv_middleware_core::{
    verify_brc29_payment_stream_with_limits, verify_brc29_script_payment_stream_with_limits,
    PaymentRefusal, ReaderRefusal, SliceSource, UnverifiableReason,
};
use bsv_middleware_core::{verify_brc29_payment_verified, PaymentVerdict};
use bsv_middleware_core::{ServiceError, VerifiedPayment};
use bsv_sdk::block::ChainParams;
use bsv_sdk::primitives::PrivateKey;
use bsv_sdk::wallet::ProtoWallet;
use std::cell::Cell;
use std::sync::Mutex;

/// The key the doors derive the expected script from, and the sender's.
pub const SERVER_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000001";
pub const SENDER_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000002";
/// The tip's median time past.
pub const MTP: u32 = 1_700_000_000;

pub fn sender() -> String {
    ProtoWallet::new(Some(PrivateKey::from_hex(SENDER_KEY).unwrap()))
        .identity_key()
        .to_hex()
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
                ReaderRefusal::Declined { .. } => "Declined",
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
