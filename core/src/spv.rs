//! The SPV decision, pure: what one merkle root's header lookup means, and
//! the loop over a proof's roots through a [`HeaderService`].
//!
//! The roots come from the payment's bundle
//! ([`verify_brc29_payment`](crate::verify_brc29_payment) asks them here,
//! lowest height first, before any height of a proof is used); nothing in
//! this module parses a BEEF.

use crate::header_service::{HeaderService, MerkleRoot, ServiceError};
use std::collections::HashMap;

/// What one merkle root's header lookup means for the payment: the pure half
/// of SPV, pinned by table tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootDecision {
    /// The header at this height carries the proof's root: it ties to the chain.
    Match,
    /// The header at this height carries a DIFFERENT root: fraud, reject.
    Mismatch,
    /// The service could not answer (outage, timeout, HTTP error, height not
    /// yet indexed, unparseable body): the root goes unchecked; the carried
    /// reason is the cause as the service said it.
    Unanswered(String),
}

/// The per-root decision. `answer` is the header service's reply for
/// `height`: `Ok(Some(root))` compares case-insensitively, `Ok(None)` (no
/// header at that height yet) and `Err` are unanswered.
pub fn decide_root(
    height: u32,
    root: &str,
    answer: Result<Option<MerkleRoot>, ServiceError>,
) -> RootDecision {
    match answer {
        Ok(Some(header_root)) if header_root.matches(root) => RootDecision::Match,
        Ok(Some(_)) => RootDecision::Mismatch,
        Ok(None) => RootDecision::Unanswered(format!("no header at height {}", height)),
        Err(reason) => RootDecision::Unanswered(reason.reason().to_string()),
    }
}

/// The outcome of checking every root of a proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootsOutcome {
    /// Every root matched its header (or there was no root to check).
    AllMatched,
    /// A root differs from its header: the first mismatch, lowest height first.
    Mismatch { height: u32, root: String },
    /// No root the service answered for mismatched, but at least one went
    /// unanswered: the lowest such height and what the service said for it.
    Unanswered { height: u32, reason: String },
}

/// The most heights one call of [`HeaderService::merkle_roots`] asks.
const HEIGHTS_PER_CALL: usize = 1_000;

/// SPV over every root, lowest height first, through `service`. `roots` is
/// `(height, root hex)` pairs sorted by height (two BUMPs that claim one
/// height with two roots are held to the one header at that height, and one
/// of them is a mismatch).
///
/// The service is asked for each height once, through
/// [`HeaderService::merkle_roots`], at most 1,000 heights a call; one that
/// has no such call is read one height at a time. The first mismatch decides
/// (a height the service has no header at never masks a mismatch at a later
/// one) and nothing more is asked. The first call or read the service does
/// not answer ends the asking too: every root not yet answered is
/// unanswered. The lowest unanswered root makes the outcome
/// [`RootsOutcome::Unanswered`], its reason ending with the wait the service
/// asked where it refused with one
/// ([`ServiceError::with_retry_after_seconds`]).
pub async fn check_roots<H: HeaderService + ?Sized>(
    roots: &[(u32, String)],
    service: &H,
) -> RootsOutcome {
    let mut heights: Vec<u32> = roots.iter().map(|(height, _)| *height).collect();
    heights.sort_unstable();
    heights.dedup();

    let mut first_unanswered: Option<(u32, String)> = None;
    let mut answers: HashMap<u32, Option<MerkleRoot>> = HashMap::new();
    let mut one_call_for_many = true;
    for (height, root) in roots {
        if !answers.contains_key(height) {
            match ask(service, *height, &heights, &mut one_call_for_many).await {
                Ok(answered) => answers.extend(answered),
                Err(refusal) => {
                    let unanswered = match (first_unanswered.take(), refusal.retry_after_seconds())
                    {
                        (None, _) => (*height, refusal.reason().to_string()),
                        (Some(first), None) => first,
                        // The lowest height keeps its own reason, and the
                        // wait asked at this one.
                        (Some((lowest, reason)), Some(seconds)) => {
                            let waits = ServiceError::new(reason).with_retry_after_seconds(seconds);
                            (lowest, waits.reason().to_string())
                        }
                    };
                    first_unanswered = Some(unanswered);
                    break;
                }
            }
        }
        let answer = answers.get(height).cloned().flatten();
        match decide_root(*height, root, Ok(answer)) {
            RootDecision::Match => {}
            RootDecision::Mismatch => {
                return RootsOutcome::Mismatch {
                    height: *height,
                    root: root.clone(),
                }
            }
            RootDecision::Unanswered(reason) => {
                first_unanswered.get_or_insert((*height, reason));
            }
        }
    }
    match first_unanswered {
        None => RootsOutcome::AllMatched,
        Some((height, reason)) => RootsOutcome::Unanswered { height, reason },
    }
}

/// The service's answers from `height` up: the next [`HEIGHTS_PER_CALL`] of
/// `heights` (sorted, each once) in one call, or `height` alone where the
/// service has no call for many, which is asked of it once.
async fn ask<H: HeaderService + ?Sized>(
    service: &H,
    height: u32,
    heights: &[u32],
    one_call_for_many: &mut bool,
) -> Result<Vec<(u32, Option<MerkleRoot>)>, ServiceError> {
    if *one_call_for_many {
        let from = heights.partition_point(|h| *h < height);
        let call = &heights[from..heights.len().min(from + HEIGHTS_PER_CALL)];
        if let Some(mut found) = service.merkle_roots(call).await? {
            return Ok(call.iter().map(|h| (*h, found.remove(h))).collect());
        }
        *one_call_for_many = false;
    }
    Ok(vec![(height, service.merkle_root(height).await?)])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header_service::LookupFn;
    use std::cell::RefCell;

    /// The per-root decision, as a table: match (case-insensitive) accepts,
    /// a different root rejects, an unparseable or empty root rejects, no
    /// header and a service error go unanswered with the cause.
    #[test]
    fn test_decide_root_table() {
        let root = |s: &str| Ok(Some(MerkleRoot::new(s)));
        assert_eq!(decide_root(7, "abcd", root("abcd")), RootDecision::Match);
        assert_eq!(decide_root(7, "abcd", root("ABCD")), RootDecision::Match);
        assert_eq!(decide_root(7, "abcd", root("abce")), RootDecision::Mismatch);
        assert_eq!(
            decide_root(7, "abcd", root("")),
            RootDecision::Mismatch,
            "an empty root from the service is not a match"
        );
        match decide_root(7, "abcd", Ok(None)) {
            RootDecision::Unanswered(reason) => assert!(reason.contains("height 7"), "{reason}"),
            other => panic!("expected Unanswered, got {other:?}"),
        }
        assert_eq!(
            decide_root(7, "abcd", Err(ServiceError::new("header service HTTP 503"))),
            RootDecision::Unanswered("header service HTTP 503".into()),
            "the service's own words, the height carried beside them"
        );
    }

    /// The SPV loop over several roots: all matching accepts; one mismatch
    /// rejects naming its height and root; unanswered lookups report the
    /// lowest height and its cause; a height with no header never masks a
    /// mismatch at another; a read not answered ends the asking; two roots at
    /// one height are held to its one header.
    #[tokio::test]
    async fn test_check_roots_table() {
        let roots: Vec<(u32, String)> = vec![(100, "aa".to_string()), (200, "bb".to_string())];
        let answer = |table: &'static [(u32, Result<&'static str, &'static str>)]| {
            LookupFn(move |height: u32| {
                let found = table
                    .iter()
                    .find(|(h, _)| *h == height)
                    .map(|(_, r)| {
                        r.map(|s| Some(MerkleRoot::new(s)))
                            .map_err(ServiceError::new)
                    })
                    .unwrap_or(Ok(None));
                async move { found }
            })
        };

        assert_eq!(
            check_roots(&roots, &answer(&[(100, Ok("aa")), (200, Ok("bb"))])).await,
            RootsOutcome::AllMatched
        );

        assert_eq!(
            check_roots(&roots, &answer(&[(100, Ok("aa")), (200, Ok("zz"))])).await,
            RootsOutcome::Mismatch {
                height: 200,
                root: "bb".into()
            }
        );

        assert_eq!(
            check_roots(
                &roots,
                &answer(&[(100, Err("timeout")), (200, Err("HTTP 503"))]),
            )
            .await,
            RootsOutcome::Unanswered {
                height: 100,
                reason: "timeout".into()
            },
            "the lowest unanswered height, with what the service said"
        );

        assert_eq!(
            check_roots(&roots, &answer(&[(100, Err("timeout")), (200, Ok("zz"))])).await,
            RootsOutcome::Unanswered {
                height: 100,
                reason: "timeout".into()
            },
            "nothing is asked after a read the service does not answer"
        );

        assert_eq!(
            check_roots(&roots, &answer(&[(200, Ok("zz"))])).await,
            RootsOutcome::Mismatch {
                height: 200,
                root: "bb".into()
            },
            "a height the service has no header at never masks a mismatch"
        );

        match check_roots(&roots, &answer(&[(100, Ok("aa"))])).await {
            RootsOutcome::Unanswered { height, reason } => {
                assert_eq!(height, 200);
                assert!(reason.contains("no header at height 200"), "{reason}");
            }
            other => panic!("expected Unanswered, got {other:?}"),
        }

        assert_eq!(
            check_roots(&[], &answer(&[])).await,
            RootsOutcome::AllMatched,
            "no roots: nothing to check"
        );

        let two_at_one_height = vec![(100, "aa".to_string()), (100, "cc".to_string())];
        assert_eq!(
            check_roots(&two_at_one_height, &answer(&[(100, Ok("aa"))])).await,
            RootsOutcome::Mismatch {
                height: 100,
                root: "cc".into()
            },
            "two roots at one height: the one the header does not carry is a mismatch"
        );
    }

    /// A service with a call for many heights: the roots it holds, the calls
    /// it answers before it answers no more, the calls it has the route for
    /// before it has none, and what it was asked.
    struct Many {
        held: HashMap<u32, MerkleRoot>,
        answers: usize,
        routed: usize,
        calls: RefCell<Vec<Vec<u32>>>,
        reads: RefCell<Vec<u32>>,
    }

    impl Many {
        fn holding(roots: &[(u32, String)]) -> Self {
            Self {
                held: roots
                    .iter()
                    .map(|(h, root)| (*h, MerkleRoot::new(root.clone())))
                    .collect(),
                answers: usize::MAX,
                routed: usize::MAX,
                calls: RefCell::default(),
                reads: RefCell::default(),
            }
        }
        fn sizes(&self) -> Vec<usize> {
            self.calls.borrow().iter().map(Vec::len).collect()
        }
    }

    impl HeaderService for Many {
        async fn merkle_root(&self, height: u32) -> Result<Option<MerkleRoot>, ServiceError> {
            self.reads.borrow_mut().push(height);
            Ok(self.held.get(&height).cloned())
        }
        async fn merkle_roots(
            &self,
            heights: &[u32],
        ) -> Result<Option<HashMap<u32, MerkleRoot>>, ServiceError> {
            self.calls.borrow_mut().push(heights.to_vec());
            let calls = self.calls.borrow().len();
            if calls > self.answers {
                return Err(ServiceError::new("HTTP 429"));
            }
            if calls > self.routed {
                return Ok(None);
            }
            Ok(Some(
                heights
                    .iter()
                    .filter_map(|h| Some((*h, self.held.get(h)?.clone())))
                    .collect(),
            ))
        }
    }

    fn line(count: u32) -> Vec<(u32, String)> {
        (0..count).map(|h| (h, format!("{h:x}"))).collect()
    }

    /// The heights are asked in calls of at most a thousand, each height
    /// once, lowest first, and no single read is made; a reference to a
    /// service asks as the service does.
    #[tokio::test]
    async fn many_heights_are_asked_a_thousand_a_call() {
        for (count, sizes) in [
            (1, vec![1]),
            (300, vec![300]),
            (1_000, vec![1_000]),
            (1_001, vec![1_000, 1]),
            (2_500, vec![1_000, 1_000, 500]),
        ] {
            let roots = line(count);
            let service = Many::holding(&roots);
            assert_eq!(
                check_roots(&roots, &&service).await,
                RootsOutcome::AllMatched
            );
            assert_eq!(service.sizes(), sizes, "{count}");
            assert_eq!(
                service.calls.borrow().concat(),
                (0..count).collect::<Vec<_>>()
            );
            assert!(service.reads.borrow().is_empty());
        }
        let service = Many::holding(&[]);
        assert_eq!(check_roots(&[], &service).await, RootsOutcome::AllMatched);
        assert!(service.calls.borrow().is_empty(), "no roots, no call");
    }

    /// One height named by many proofs is one height of the call; the two
    /// roots at it are held to its one header.
    #[tokio::test]
    async fn a_height_many_proofs_name_is_asked_once() {
        let mut roots = vec![(7, "aa".to_string()); 3];
        roots.push((9, "bb".into()));
        let service = Many::holding(&roots);
        assert_eq!(
            check_roots(&roots, &service).await,
            RootsOutcome::AllMatched
        );
        assert_eq!(*service.calls.borrow(), [[7, 9]]);

        roots.insert(3, (7, "cc".into()));
        let service = Many::holding(&[(7, "aa".into()), (9, "bb".into())]);
        assert_eq!(
            check_roots(&roots, &service).await,
            RootsOutcome::Mismatch {
                height: 7,
                root: "cc".into()
            }
        );
        assert_eq!(*service.calls.borrow(), [[7, 9]]);
    }

    /// A height absent from the answer is unanswered, not denied, and the
    /// others are judged; a mismatch ends the asking.
    #[tokio::test]
    async fn an_absent_height_is_unanswered_and_a_mismatch_decides() {
        let roots = line(1_500);
        let mut service = Many::holding(&roots);
        service.held.remove(&40);
        assert_eq!(
            check_roots(&roots, &service).await,
            RootsOutcome::Unanswered {
                height: 40,
                reason: "no header at height 40".into()
            }
        );
        assert_eq!(service.sizes(), [1_000, 500]);

        service.calls.borrow_mut().clear();
        service.held.insert(41, MerkleRoot::new("other"));
        assert_eq!(
            check_roots(&roots, &service).await,
            RootsOutcome::Mismatch {
                height: 41,
                root: "29".into()
            }
        );
        assert_eq!(service.sizes(), [1_000]);
    }

    /// A call not answered ends the asking: no further call and no single
    /// read; the answers already given are kept. A service that has no call
    /// for many is asked for one once, then read a height at a time.
    #[tokio::test]
    async fn a_call_not_answered_ends_the_asking_and_no_call_for_many_is_read_singly() {
        let roots = line(2_500);
        let refusing = Many {
            answers: 1,
            ..Many::holding(&roots)
        };
        assert_eq!(
            check_roots(&roots, &refusing).await,
            RootsOutcome::Unanswered {
                height: 1_000,
                reason: "HTTP 429".into()
            }
        );
        assert_eq!(refusing.sizes(), [1_000, 1_000]);
        assert!(refusing.reads.borrow().is_empty());

        for (routed, sizes, read_from) in [(0, vec![1_000], 0), (1, vec![1_000, 1_000], 1_000)] {
            let unrouted = Many {
                routed,
                ..Many::holding(&roots)
            };
            assert_eq!(
                check_roots(&roots, &unrouted).await,
                RootsOutcome::AllMatched
            );
            assert_eq!(unrouted.sizes(), sizes);
            assert_eq!(
                *unrouted.reads.borrow(),
                (read_from..2_500).collect::<Vec<_>>()
            );
        }
    }
}
