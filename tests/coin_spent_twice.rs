//! A coin is spent by one input of a payment: one whose transactions spend a
//! coin twice is not taken, however its transactions are written, at the
//! core's doors and at this crate's that judge a payment's spends.
use bsv_middleware_cloudflare::core::conformance::payment as kit;
use bsv_middleware_cloudflare::core::{
    verify_brc29_payment_verified, verify_brc29_script_payment_stream_with_limits, PaymentVerdict,
    SliceSource, VerifiedPayment,
};
use bsv_middleware_cloudflare::{
    accept_verdict, verify_brc29_payment_source_with_header_service, verify_brc29_payment_verdict,
    verify_brc29_payment_with_header_lookup, PaymentVerifyError,
};
use bsv_sdk::primitives::{sha256d, to_var_int};
use std::collections::{BTreeMap, BTreeSet};

/// A coin a transaction spends.
#[derive(Clone, Copy)]
enum Coin {
    /// An output of a transaction of the payment, by its place in the shape.
    Of(usize, u32),
    /// Output 0 of a transaction the payment does not hold.
    Outside(u8),
}
use Coin::{Of, Outside};

/// A transaction of a payment: whether a proof carries it, and the coins it
/// spends. Its outputs 0 and 1 are coins; the last of a shape is the subject,
/// which pays the server.
type Tx = (bool, Vec<Coin>);

/// A payment that spends one coin twice.
struct Shape {
    name: &'static str,
    txs: Vec<Tx>,
    /// The transaction that spends the coin again, and the coin it spends in
    /// the payment beside this one that spends each coin once.
    again: (usize, Coin),
    /// The transaction whose coins are locked by `lock`, every other by a
    /// script that passes.
    locked: Option<(usize, Vec<u8>)>,
    work_limit: Option<u64>,
}

/// A script of `n` doublings of an element, which passes.
fn doublings(n: usize) -> Vec<u8> {
    [vec![0x51], [0x76, 0x7e].repeat(n), vec![0x75, 0x51]].concat()
}

fn shapes() -> Vec<Shape> {
    let (proven, unproven) = (true, false);
    let shape = |name, txs: &[Tx], again| Shape {
        name,
        txs: txs.to_vec(),
        again,
        locked: None,
        work_limit: None,
    };
    let one_proven = [
        (proven, vec![Outside(1)]),
        (proven, vec![Of(0, 0)]),
        (unproven, vec![Of(0, 0)]),
        (unproven, vec![Of(1, 0), Of(2, 0)]),
    ];
    let outside = [
        (proven, vec![Outside(1)]),
        (proven, vec![Outside(1)]),
        (unproven, vec![Of(0, 0)]),
        (unproven, vec![Of(1, 0), Of(2, 0)]),
    ];
    vec![
        shape(
            "a proven spend and an unproven one",
            &one_proven,
            (2, Of(0, 1)),
        ),
        Shape {
            locked: Some((0, doublings(24))),
            ..shape(
                "a proven spend and an unproven one past the memory budget",
                &one_proven,
                (2, Of(0, 1)),
            )
        },
        Shape {
            locked: Some((0, doublings(12))),
            work_limit: Some(1_000),
            ..shape(
                "a proven spend and an unproven one past the host's work limit",
                &one_proven,
                (2, Of(0, 1)),
            )
        },
        shape(
            "two proven spends of a coin of the payment",
            &[
                (proven, vec![Outside(1)]),
                (proven, vec![Of(0, 0)]),
                (proven, vec![Of(0, 0)]),
                (unproven, vec![Of(1, 0), Of(2, 0)]),
            ],
            (2, Of(0, 1)),
        ),
        shape(
            "two proven spends of a coin from outside the payment",
            &outside,
            (1, Outside(2)),
        ),
        Shape {
            locked: Some((0, doublings(24))),
            ..shape(
                "two proven spends, and a script past the memory budget",
                &outside,
                (1, Outside(2)),
            )
        },
        Shape {
            locked: Some((0, doublings(12))),
            work_limit: Some(1_000),
            ..shape(
                "two proven spends, and a script past the host's work limit",
                &outside,
                (1, Outside(2)),
            )
        },
        shape(
            "two unproven spends",
            &[
                (proven, vec![Outside(1)]),
                (unproven, vec![Of(0, 0)]),
                (unproven, vec![Of(0, 0)]),
                (unproven, vec![Of(1, 0), Of(2, 0)]),
            ],
            (2, Of(0, 1)),
        ),
        shape(
            "two unproven spends, a proven transaction resting on one",
            &[
                (proven, vec![Outside(1)]),
                (unproven, vec![Of(0, 0)]),
                (unproven, vec![Of(0, 0)]),
                (proven, vec![Of(2, 0)]),
                (unproven, vec![Of(1, 0), Of(3, 0)]),
            ],
            (2, Of(0, 1)),
        ),
    ]
}

/// The payment of `txs`, its entries written in `order`, as Atomic BEEF; each
/// proof is of a block of its own, whose root the header source confirms.
fn payment(txs: &[Tx], locked: Option<&(usize, Vec<u8>)>, order: &[usize]) -> kit::Case {
    let (mut ids, mut entries) = (Vec::<[u8; 32]>::new(), Vec::new());
    let (mut bumps, mut roots) = (Vec::new(), Vec::new());
    for (k, (proven, spends)) in txs.iter().enumerate() {
        let inputs: Vec<kit::Input> = spends
            .iter()
            .map(|coin| match *coin {
                Of(tx, vout) => (ids[tx], vout, vec![]),
                Outside(n) => ([n; 32], 0, vec![]),
            })
            .collect();
        let lock = match locked {
            Some((tx, lock)) if *tx == k => lock.clone(),
            _ => kit::ANY_ERA.to_vec(),
        };
        let outputs = if k + 1 == txs.len() {
            vec![(kit::PRICE, kit::server_script())]
        } else {
            // Less than any coin of an earlier transaction, and no two alike.
            let amount = 1_000_000 >> (2 * k);
            vec![(amount, lock.clone()), (amount, lock)]
        };
        let raw = kit::raw_tx(1, &inputs, &outputs);
        let id = sha256d(&raw);
        let mut entry = vec![0];
        if *proven {
            entry = vec![1, roots.len() as u8];
            let height = 950_000 + k as u32;
            bumps.extend(to_var_int(u64::from(height)));
            bumps.extend([1, 1, 0, 2]);
            bumps.extend(id);
            roots.push((
                height,
                hex::encode(id.iter().rev().copied().collect::<Vec<_>>()),
            ));
        }
        entry.extend(&raw);
        entries.push((entry, raw));
        ids.push(id);
    }
    let mut bytes = 0x0101_0101u32.to_le_bytes().to_vec();
    bytes.extend(ids.last().expect("a subject"));
    bytes.extend(0xEFBE_0002u32.to_le_bytes());
    bytes.push(roots.len() as u8);
    bytes.extend(bumps);
    bytes.push(order.len() as u8);
    order.iter().for_each(|k| bytes.extend(&entries[*k].0));
    kit::Built {
        bytes,
        subject: entries.pop().expect("a subject").1,
        lock: vec![],
        roots,
    }
    .case("a coin spent twice", Some(kit::NOW))
}

/// Every order of `n` entries.
fn orders(n: usize) -> Vec<Vec<usize>> {
    (0..n).fold(vec![vec![]], |shorter, last| {
        shorter
            .iter()
            .flat_map(|order| {
                (0..=order.len()).map(move |at| {
                    let mut order = order.clone();
                    order.insert(at, last);
                    order
                })
            })
            .collect()
    })
}

/// What a payer is answered: the status, the code, and in the wallet server's
/// words the cause of an answer that is no verdict, else its code; `None`: the
/// payment is taken.
type Answer = Option<(u16, &'static str, Option<&'static str>)>;

fn answer<T>(result: Result<T, PaymentVerifyError>) -> Answer {
    let error = result.err()?;
    let (status, code) = error.response_class();
    let cause = match &error {
        PaymentVerifyError::Unverifiable { reason } => {
            reason.node_answer().map(|a| a.cause.unwrap_or(a.code))
        }
        _ => None,
    };
    // No proof cures a coin spent twice, and this answer says so.
    if cause == Some("other") {
        let text = error.to_string();
        assert!(text.contains("the payment shows this transaction mined"));
        assert!(
            text.contains("a payment that spends a coin twice is not taken with any proof"),
            "{text}"
        );
    }
    Some((status, code, cause))
}

/// A word of the core's as this crate answers it.
fn word(result: Result<VerifiedPayment, PaymentVerdict>) -> Answer {
    answer(result.or_else(|refused| {
        accept_verdict(refused).map(|_| -> VerifiedPayment { unreachable!("a refusal is taken") })
    }))
}

/// `case` through the core's doors that take the server's key and the expected
/// script, and through this crate's that take a header service, a lookup and a
/// byte source: one answer. The doors that take a header service's URL are the
/// last of these with that service.
async fn every_door(case: &kit::Case, work_limit: Option<u64>) -> Answer {
    let (headers, sender) = (case.headers(), kit::sender());
    let (key, prefix, suffix) = (kit::SERVER_KEY, kit::PREFIX, kit::SUFFIX);
    let (bytes, price) = (&case.bytes[..], case.price);
    let by_key = verify_brc29_payment_verified(
        key,
        &sender,
        prefix,
        suffix,
        bytes,
        0,
        price,
        Some(&headers),
        work_limit,
    );
    let by_key = word(by_key.await.expect("the server's key derives"));
    let by_script = verify_brc29_script_payment_stream_with_limits(
        &case.expected_script,
        &mut SliceSource::new(bytes),
        0,
        price,
        Some(&headers),
        work_limit,
        None,
        None,
    )
    .await
    .expect("a slice is no fault");
    assert_eq!(word(by_script.map_err(|r| r.verdict)), by_key);
    let by_source = verify_brc29_payment_source_with_header_service(
        key,
        &sender,
        prefix,
        suffix,
        &mut SliceSource::new(bytes),
        0,
        price,
        Some(&headers),
        work_limit,
        None,
        None,
    )
    .await;
    assert_eq!(answer(by_source), by_key);
    // These two take no work limit.
    if work_limit.is_none() {
        let by_verdict = verify_brc29_payment_verdict(
            key,
            &sender,
            prefix,
            suffix,
            bytes,
            0,
            price,
            Some(&headers),
        );
        assert_eq!(answer(by_verdict.await.and_then(accept_verdict)), by_key);
        let by_lookup = verify_brc29_payment_with_header_lookup(
            key,
            &sender,
            prefix,
            suffix,
            bytes,
            0,
            price,
            |height| {
                let root = case.roots.iter().find(|(h, _)| *h == height);
                let root = root.map(|(_, root)| root.clone());
                async move { root.ok_or_else(|| "no header".to_string()) }
            },
        );
        assert_eq!(answer(by_lookup.await), by_key);
    }
    by_key
}

/// Each shape in every order of its entries: none is taken, and each answer is
/// one the changelog names. The same payment, its coins each spent once and its
/// scripts within every bound, is taken in every order.
#[tokio::test]
async fn a_payment_that_spends_a_coin_twice_is_not_taken() {
    let named = BTreeSet::from([
        (400, "ERR_PAYMENT_INVALID", Some("ERR_SPEND_REFUSED")),
        (422, "ERR_NOT_JUDGED", Some("other")),
        (422, "ERR_PAYMENT_MEMORY", Some("memoryBudget")),
        (422, "ERR_PAYMENT_WORK", Some("workBudget")),
    ]);
    let mut met = BTreeSet::new();
    for shape in shapes() {
        let mut once = shape.txs.clone();
        once[shape.again.0].1 = vec![shape.again.1];
        let mut answers = BTreeMap::<_, Vec<String>>::new();
        for order in orders(shape.txs.len()) {
            let twice = payment(&shape.txs, shape.locked.as_ref(), &order);
            let answer = every_door(&twice, shape.work_limit).await;
            let Some(refused) = answer else {
                panic!("{}, written {order:?}: taken", shape.name);
            };
            assert!(
                named.contains(&refused),
                "{}, written {order:?}: {refused:?}",
                shape.name
            );
            // The text's word: presented again with the own proof of any
            // ancestor that lacks it, the one named among them, it is not taken.
            for k in 0..shape.txs.len() - 1 {
                if refused.2 == Some("other") && !shape.txs[k].0 {
                    let mut with = shape.txs.clone();
                    with[k].0 = true;
                    let again = payment(&with, shape.locked.as_ref(), &order);
                    let again = every_door(&again, shape.work_limit).await;
                    assert!(again.is_some(), "{}, {order:?}, {k}: taken", shape.name);
                }
            }
            let once = every_door(&payment(&once, None, &order), None).await;
            assert_eq!(once, None, "{}, written {order:?}: spent once", shape.name);
            met.insert(refused);
            let order = order.iter().map(usize::to_string).collect();
            answers.entry(refused).or_default().push(order);
        }
        println!("{}: {answers:?}", shape.name);
    }
    assert_eq!(met, named, "each answer named is met");
}

/// The other half of that text: a payment that spends each coin once, answered
/// so for a transaction whose own proof it does not hold, is taken when the
/// same payment is presented again with that proof, in every order.
#[tokio::test]
async fn the_same_payment_with_the_named_transactions_own_proof_is_taken() {
    // A push of one byte written longer than it need be: a script refused of a
    // transaction not yet mined, and one a block may hold.
    let locked = Some((0, vec![0x01, 0x01]));
    let mut txs = vec![
        (true, vec![Outside(1)]),
        (false, vec![Of(0, 0)]),
        (true, vec![Of(1, 0)]),
        (false, vec![Of(1, 1), Of(2, 0)]),
    ];
    for order in orders(txs.len()) {
        txs[1].0 = false;
        let without = every_door(&payment(&txs, locked.as_ref(), &order), None).await;
        let other = Some((422, "ERR_NOT_JUDGED", Some("other")));
        assert_eq!(without, other, "written {order:?}");
        txs[1].0 = true;
        let with = every_door(&payment(&txs, locked.as_ref(), &order), None).await;
        assert_eq!(with, None, "written {order:?}: with its own proof");
    }
}
