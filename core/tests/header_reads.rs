//! What the payment check asks a header service that is read one height at a
//! time: each height once, and nothing more after the first read it does not
//! answer.

#![cfg(feature = "conformance")]

use bsv_middleware_core::conformance::payment::{
    self as kit, build, Built, Spend, Tx, ANY_ERA, PRICE,
};
use bsv_middleware_core::{
    check_roots, verify_brc29_payment_verified, HeaderService, LookupFn, MerkleRoot,
    PaymentVerdict, RootsOutcome, ServiceError, UnverifiableReason, VerifiedPayment,
};
use std::cell::RefCell;

const FIRST: u32 = 900_000;

/// A payment over a line of `count` transactions, the k-th proven at
/// `height(k)`.
fn payment(count: u32, height: impl Fn(u32) -> u32) -> Built {
    let shape: Vec<Tx> = (0..count)
        .map(|k| Tx {
            inputs: k.checked_sub(1).map(|p| p as usize).into_iter().collect(),
            proven: Some(height(k)),
        })
        .collect();
    build(&shape, count as usize - 1, &Spend::plain(&ANY_ERA))
}

/// A header service with the single read alone: it holds `held`, answers no
/// read after `answers` of them, and writes down every height asked.
struct OneByOne {
    held: Vec<(u32, String)>,
    answers: usize,
    asked: RefCell<Vec<u32>>,
}

impl OneByOne {
    fn holding(held: &[(u32, String)]) -> Self {
        Self {
            held: held.to_vec(),
            answers: usize::MAX,
            asked: RefCell::new(Vec::new()),
        }
    }
}

impl HeaderService for OneByOne {
    async fn merkle_root(&self, height: u32) -> Result<Option<MerkleRoot>, ServiceError> {
        self.asked.borrow_mut().push(height);
        if self.asked.borrow().len() > self.answers {
            return Err(ServiceError::new("header service HTTP 429"));
        }
        Ok(self
            .held
            .iter()
            .find(|(h, _)| *h == height)
            .map(|(_, root)| MerkleRoot::new(root.clone())))
    }
}

async fn check(built: &Built, service: &OneByOne) -> Result<VerifiedPayment, PaymentVerdict> {
    verify_brc29_payment_verified(
        kit::SERVER_KEY,
        &kit::sender(),
        kit::PREFIX,
        kit::SUFFIX,
        &built.bytes,
        0,
        PRICE,
        Some(service),
        None,
    )
    .await
    .expect("a slice is no fault")
}

#[tokio::test]
async fn three_hundred_heights_are_read_each_once_lowest_first() {
    let built = payment(300, |k| FIRST + k);
    let service = OneByOne::holding(&built.roots);
    let answer = check(&built, &service).await;
    assert_eq!(answer.expect("the payment is taken").satoshis, PRICE);
    let heights: Vec<u32> = (FIRST..FIRST + 300).collect();
    assert_eq!(*service.asked.borrow(), heights);
}

#[tokio::test]
async fn the_reads_end_at_the_first_one_not_answered() {
    let built = payment(300, |k| FIRST + k);
    let service = OneByOne {
        answers: 9,
        ..OneByOne::holding(&built.roots)
    };
    let answer = check(&built, &service).await;
    assert_eq!(
        answer,
        Err(PaymentVerdict::Unverifiable {
            reason: UnverifiableReason::HeaderLookupFailed {
                height: FIRST + 9,
                reason: "header service HTTP 429".into(),
            }
        })
    );
    assert_eq!(service.asked.borrow().len(), 10, "reads asked");
}

/// The wait a header service asks with its refusal is the answer's, whether
/// the lowest height is the one refused or one it holds no header at.
#[tokio::test]
async fn the_wait_the_service_asks_is_the_answers() {
    let service = LookupFn(|height: u32| async move {
        if height == FIRST {
            return Ok(None);
        }
        Err(ServiceError::new("header service HTTP 429").with_retry_after_seconds(30))
    });
    let roots = |from: u32| vec![(from, "aa".to_string()), (from + 1, "bb".to_string())];
    for from in [FIRST, FIRST + 1] {
        let RootsOutcome::Unanswered { height, reason } = check_roots(&roots(from), &service).await
        else {
            panic!("no root is answered");
        };
        assert_eq!(height, from);
        assert_eq!(reason.contains("HTTP 429"), from != FIRST, "{reason}");
        let answer = UnverifiableReason::HeaderLookupFailed { height, reason };
        assert_eq!(answer.retry_after_seconds(), Some(30));
    }
}

#[tokio::test]
async fn a_height_is_read_once_whatever_the_proofs_at_it() {
    // One root named by three proofs.
    let service = OneByOne::holding(&[(FIRST, "aa".into())]);
    let one_root = vec![(FIRST, "aa".to_string()); 3];
    assert_eq!(
        check_roots(&one_root, &service).await,
        RootsOutcome::AllMatched
    );
    assert_eq!(service.asked.borrow().len(), 1, "reads asked for one root");

    // Five proofs at one height, a root each: the header carries the first.
    let built = payment(5, |_| FIRST);
    let mut roots = built.roots.clone();
    roots.sort_unstable();
    let service = OneByOne::holding(&roots[..1]);
    let answer = check(&built, &service).await;
    assert_eq!(
        answer,
        Err(PaymentVerdict::RootMismatch {
            height: FIRST,
            root: roots[1].1.clone(),
        })
    );
    assert_eq!(service.asked.borrow().len(), 1, "reads asked for five");
}

#[tokio::test]
async fn a_height_not_held_leaves_its_root_unanswered_and_the_others_judged() {
    let built = payment(3, |k| FIRST + k);
    let mut held = built.roots.clone();
    held.remove(0);
    let service = OneByOne::holding(&held);
    assert_eq!(
        check(&built, &service).await,
        Err(PaymentVerdict::Unverifiable {
            reason: UnverifiableReason::HeaderLookupFailed {
                height: FIRST,
                reason: format!("no header at height {FIRST}"),
            }
        })
    );
    assert_eq!(service.asked.borrow().len(), 3, "reads asked");

    held[1].1 = "00".repeat(32);
    assert_eq!(
        check(&built, &OneByOne::holding(&held)).await,
        Err(PaymentVerdict::RootMismatch {
            height: FIRST + 2,
            root: built.roots[2].1.clone(),
        })
    );
}
