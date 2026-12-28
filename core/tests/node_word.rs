//! The exported payment check judges a payment's scripts under the node's
//! word of the spend's era, and settles an unproven coin's era by the
//! interval its creator's height can lie in.
//!
//! The cases, the stack's ten rows and the properties are the crate's
//! conformance kit (`conformance::payment`), run here through every door
//! of the check: the doors that take the server's key and the door that
//! takes the expected script (`doors::every_door` compares them payment by
//! payment), and the script door alone as a host calls it.

#![cfg(feature = "conformance")]

#[path = "support/doors.rs"]
mod doors;

use bsv_middleware_core::conformance::payment::{
    self, build, class_of, every_form, node_word_rules, Case, Class, Spend, Tx, EVERY_FORM_SEED,
    PRICE, VECTORS,
};
use bsv_middleware_core::{
    verify_brc29_payment_stream_with_limits, verify_brc29_script_payment_stream_with_limits,
    SliceSource,
};
use doors::{every_door, DOORS_COMPARED, TYPED_SEEN};

/// A case through every door, compared ([`every_door`]): the slice door's
/// class.
async fn through_every_door(case: Case) -> Class {
    class_of(
        &every_door(
            &case.bytes,
            case.output_index,
            case.price,
            &case.roots,
            Ok(case.tip),
            None,
        )
        .await,
    )
}

/// A case through the script door, as a host that holds the expected
/// script calls it, over the case's own header source.
async fn through_the_script_door(case: Case) -> Class {
    let headers = case.headers();
    let answer = verify_brc29_script_payment_stream_with_limits(
        &case.expected_script,
        &mut SliceSource::new(&case.bytes),
        case.output_index,
        case.price,
        Some(&headers),
        None,
        None,
        None,
    )
    .await
    .expect("a slice is no fault");
    class_of(&answer.map_err(|r| r.verdict))
}

/// A case through the widest door that takes the server's key.
async fn through_the_key_door(case: Case) -> Class {
    let headers = case.headers();
    let answer = verify_brc29_payment_stream_with_limits(
        payment::SERVER_KEY,
        &payment::sender(),
        payment::PREFIX,
        payment::SUFFIX,
        &mut SliceSource::new(&case.bytes),
        case.output_index,
        case.price,
        Some(&headers),
        None,
        None,
        None,
    )
    .await
    .expect("the server's key derives");
    class_of(&answer)
}

fn assert_clean(door: &str, report: &payment::Report) {
    println!("{door}:\n{}", report.table());
    assert!(
        report.wrong().is_empty(),
        "{door}: {} of {} cases off",
        report.wrong().len(),
        report.outcomes.len()
    );
    assert_eq!(report.count("rule"), 8);
    assert_eq!(report.count("lock"), 4);
    // Nine rows a payment, each its verdict, the eras its coin is read
    // under and two lock times about its spend height.
    assert_eq!(report.count("row"), 9 * 4);
    assert_eq!(report.count("root"), 3);
    assert_eq!(report.count("form"), 3);
    assert_eq!(report.count("own proof"), 21);
    assert_eq!(report.count("settled"), 8 * 4 * 3);
    assert_eq!(report.count("found"), 1);
}

/// The kit through every door, compared payment by payment: every rule of
/// the node's word that decides a spend by the era or the forks; the two
/// era locks; the stack's ten rows (each row's verdict, the eras its coin
/// is read under and the spend height judged at); a proof's root not
/// carried, carried and not answered; properties (i) and (ii).
#[tokio::test]
async fn the_payment_kit_through_every_door() {
    let before = DOORS_COMPARED.with(|n| n.get());
    let report = payment::run(through_every_door).await;
    assert_clean("every door", &report);
    let compared = DOORS_COMPARED.with(|n| n.get()) - before;
    let seen = TYPED_SEEN.with(|s| s.borrow().clone());
    println!(
        "{} cases, {compared} payments through every door; typed values beside the word: {}",
        report.outcomes.len(),
        seen.len()
    );
    assert_eq!(compared, report.outcomes.len());
}

/// The kit through the key door and through the script door, each as a
/// host calls it over the case's own header source: the same answers.
#[tokio::test]
async fn the_payment_kit_through_the_key_door_and_the_script_door() {
    let by_key = payment::run(through_the_key_door).await;
    let by_script = payment::run(through_the_script_door).await;
    assert_clean("key door", &by_key);
    assert_clean("script door", &by_script);
    let classes =
        |r: &payment::Report| r.outcomes.iter().map(|o| o.got.clone()).collect::<Vec<_>>();
    assert_eq!(classes(&by_key), classes(&by_script));
}

/// Each rule's payment with no tip named and with a tip the source cannot
/// answer: every door answers alike and asks alike.
#[tokio::test]
async fn with_no_tip_and_an_unanswered_tip_every_door_answers_alike() {
    let before = DOORS_COMPARED.with(|n| n.get());
    for tip in [Ok(None), Err(())] {
        for d in node_word_rules() {
            let b = build(&[Tx::proven(d.coin)], 0, &d.spend);
            let _ = every_door(&b.bytes, 0, PRICE, &b.roots, tip, None).await;
        }
    }
    assert_eq!(DOORS_COMPARED.with(|n| n.get()) - before, 16);
}

/// Property (iv): with no header source, no payment is judged at all: every
/// one, an unproven coin's among them, is `NoHeaderService`, never taken.
#[tokio::test]
async fn with_no_header_source_nothing_is_taken() {
    let mut cases = 0;
    let mut spends: Vec<Spend> = node_word_rules().into_iter().map(|d| d.spend).collect();
    for lock in [
        &payment::NEWER_ONLY[..],
        &payment::OLDER_ONLY,
        &payment::ANY_ERA,
    ] {
        spends.push(Spend::plain(lock));
    }
    for spend in spends {
        for floor in [900_000, 950_000] {
            let b = build(&[Tx::proven(floor), Tx::over(&[0])], 1, &spend);
            let answer = bsv_middleware_core::verify_brc29_payment_verified(
                payment::SERVER_KEY,
                &payment::sender(),
                payment::PREFIX,
                payment::SUFFIX,
                &b.bytes,
                0,
                PRICE,
                None::<&payment::CaseHeaders>,
                None,
            )
            .await
            .unwrap();
            assert_eq!(
                answer,
                Err(bsv_middleware_core::PaymentVerdict::NoHeaderService)
            );
            cases += 1;
        }
    }
    println!("no header source: {cases} payments, none taken");
}

/// The property over every form of bundle the library's reader admits
/// (`conformance::payment::every_form`), through the key door and the
/// script door, which answer alike form by form: the check answers taken
/// only where the library's verifier alone answers valid, of the
/// transaction it judged, and every unproven transaction that transaction
/// rests on passes under every era its coins' intervals touch; with no
/// root confirmed, nothing is taken. `EVERY_FORM_COUNT` sets how many forms
/// are drawn (8,000 by default, within a minute of the hosted test job), `EVERY_FORM_SEED` the seed (hex).
#[tokio::test]
async fn every_form_against_the_librarys_own_verdict() {
    let count = std::env::var("EVERY_FORM_COUNT")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(8_000);
    let seed = std::env::var("EVERY_FORM_SEED")
        .ok()
        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .unwrap_or(EVERY_FORM_SEED);
    let started = std::time::Instant::now();
    let report = every_form(count, seed, |case: Case| async move {
        let by_key = through_the_key_door(case.clone()).await;
        let by_script = through_the_script_door(case.clone()).await;
        assert_eq!(by_key, by_script, "the doors differ on {}", case.name);
        by_key
    })
    .await;
    println!(
        "{count} forms, seed {seed:#x}, in {:.1} s",
        started.elapsed().as_secs_f64()
    );
    println!("the check's classes: {:?}", report.classes);
    println!("the verifier's alone: {:?}", report.library);
    println!(
        "the verifier alone takes, the check does not: {:?}",
        report.strict
    );
    println!(
        "  of them written as an ordinary payment: {:?}",
        report.strict_plain
    );
    println!("forms drawing each dimension: {:?}", report.dimensions);
    println!("  of them taken by the check: {:?}", report.taken);
    println!("{} of {count} forms differ", report.differ.len());
    for d in report.differ.iter().take(10) {
        println!(
            "form {} (tip {:?}): {}\n  door {}\n  library {}\n  bytes {}",
            d.n, d.tip, d.why, d.door, d.library, d.bytes
        );
    }
    assert!(
        report.differ.is_empty(),
        "{} of {count} forms differ",
        report.differ.len()
    );
}

/// A payment whose proven parent is given by its id alone is not judged:
/// the answer carries the wallet server's members and says what to present,
/// through the word and through the typed refusal, which render alike.
#[tokio::test]
async fn a_parent_by_id_alone_is_not_judged_at_every_door() {
    use bsv_middleware_core::{PaymentVerdict, ReaderRefusal};
    let b = payment::over_a_parent_by_id_alone();
    let case = b.case("a parent by its id alone", Some(payment::NOW));
    let subject = bsv_sdk::primitives::sha256d(&b.subject);
    let mut shown = subject;
    shown.reverse();
    let txid = hex::encode(shown);
    let headers = case.headers();
    let refusal = verify_brc29_script_payment_stream_with_limits(
        &case.expected_script,
        &mut SliceSource::new(&case.bytes),
        0,
        PRICE,
        Some(&headers),
        None,
        None,
        None,
    )
    .await
    .unwrap()
    .unwrap_err();
    let PaymentVerdict::Unverifiable { reason } = &refusal.verdict else {
        panic!("{refusal:?}");
    };
    let answer = reason.node_answer().expect("a spend's answer");
    assert_eq!(
        answer.data(),
        serde_json::json!({
            "code": "ERR_NOT_JUDGED", "cause": "other", "txid": txid, "input": 0
        })
    );
    assert_eq!(
        reason.to_string(),
        format!("Not judged here (other): input 0 of transaction {txid}: the input's parent is given by its id alone: present the same payment again with that transaction's bytes, ahead of the transaction that spends it. No verdict on the payment: do not pay a second time for it.")
    );
    assert!(
        matches!(&refusal.typed, Some(typed @ ReaderRefusal::Declined { input: Some(0), txid, .. })
            if *txid == subject && typed.reason() == *reason),
        "{refusal:?}"
    );
    let word = bsv_middleware_core::verify_brc29_payment(
        payment::SERVER_KEY,
        &payment::sender(),
        payment::PREFIX,
        payment::SUFFIX,
        &case.bytes,
        0,
        PRICE,
        Some(&headers),
        None,
    )
    .await
    .unwrap();
    assert_eq!(word, refusal.verdict);
}

/// The two answers a transaction's own proof cures: each names the
/// transaction, no input, and that remedy, on the wallet server's wire.
#[tokio::test]
async fn the_two_answers_a_transactions_own_proof_cures() {
    let held = std::cell::RefCell::new(Vec::new());
    let _ = payment::run(|case: Case| {
        let held = &held;
        async move {
            let headers = case.headers();
            let answer = bsv_middleware_core::verify_brc29_payment_verified(
                payment::SERVER_KEY,
                &payment::sender(),
                payment::PREFIX,
                payment::SUFFIX,
                &case.bytes,
                case.output_index,
                case.price,
                Some(&headers),
                None,
            )
            .await
            .unwrap();
            if let Err(bsv_middleware_core::PaymentVerdict::Unverifiable { reason }) = &answer {
                held.borrow_mut().push((case.name.clone(), reason.clone()));
            }
            class_of(&answer)
        }
    })
    .await;
    for (name, cause) in [
        (
            "a refused ancestor that a proven parent of the payment rests on",
            "other",
        ),
        (
            "an ancestor pays a script hash, its coin proven before Genesis",
            "beforeGenesis",
        ),
    ] {
        let held = held.borrow();
        let (_, reason) = held.iter().find(|(n, _)| n == name).expect(name);
        let answer = reason.node_answer().expect("a spend's answer");
        assert_eq!(
            answer.data(),
            serde_json::json!({
                "code": "ERR_NOT_JUDGED", "cause": cause, "txid": answer.txid, "input": null
            })
        );
        let text = reason.to_string();
        let named = format!("Not judged here ({cause}): transaction {}: ", answer.txid);
        assert!(text.starts_with(&named), "{text}");
        assert!(
            text.contains(
                "present the same payment again with this transaction's own proof. No verdict on \
                 the payment: do not pay a second time for it."
            ),
            "{text}"
        );
    }
}

/// The rule alone, carried with the rule's file: this crate's floor,
/// interval, readings and verdict for each row's shape at the row's tip
/// equal the row's.
#[test]
fn the_rule_itself_on_every_row_of_the_stacks_coin_era_vectors() {
    use bsv_middleware_core::coin_era::{self, Creator, Era};
    use bsv_middleware_core::ChainParams;
    let chain = ChainParams::mainnet();
    let era = |name: &str| match name {
        "before_genesis" => Era::BeforeGenesis,
        "after_genesis" => Era::AfterGenesis,
        "after_chronicle" => Era::AfterChronicle,
        other => panic!("an era this test does not name: {other}"),
    };
    let file: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
    let rows = file["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 10);
    let mut wrong = Vec::new();
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let shape = row["beef"].as_array().unwrap();
        let highest = shape
            .iter()
            .filter_map(|t| t["checked_height"].as_u64())
            .max()
            .map(|h| h as u32);
        let mut creators: Vec<Creator> = Vec::new();
        for t in shape {
            let creator = match t["checked_height"].as_u64() {
                Some(h) => Creator::Proven(h as u32),
                None => Creator::Unproven {
                    floor: coin_era::floor_of(
                        t["inputs"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|i| i.as_u64().map(|p| creators[p as usize])),
                    ),
                },
            };
            creators.push(creator);
        }
        let coin = creators[row["coin"].as_u64().unwrap() as usize];
        let tip = row["door_tip"].as_u64().map(|t| t as u32);
        let spend = coin_era::spend_height(tip, highest, &chain);
        let interval = coin_era::interval(coin, spend);
        let readings = coin_era::readings(interval, &chain);
        let judgment: Vec<Era> = row["judgment"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| era(e.as_str().unwrap()))
            .collect();
        let verdict = coin_era::verdict(&readings, |e| judgment.contains(&e));
        let ours = (
            spend,
            match coin {
                Creator::Proven(h) => Some(h),
                Creator::Unproven { floor } => floor,
            },
            interval.low,
            interval.high,
            readings.clone(),
            match verdict {
                coin_era::Verdict::Taken => ("taken", None),
                coin_era::Verdict::Refused => ("refused", None),
                coin_era::Verdict::NotJudged(c) if c == coin_era::COIN_ERA_UNSETTLED => {
                    ("not_judged", Some("eras_differ"))
                }
                coin_era::Verdict::NotJudged(_) => ("not_judged", Some("before_genesis")),
            },
        );
        let theirs = (
            row["spend_height"].as_u64().unwrap() as u32,
            row["floor"].as_u64().map(|f| f as u32),
            row["low_end"].as_u64().unwrap() as u32,
            row["high_end"].as_u64().unwrap() as u32,
            row["readings"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| era(e.as_str().unwrap()))
                .collect::<Vec<_>>(),
            (
                row["rule_verdict"]["verdict"].as_str().unwrap(),
                row["rule_verdict"]["cause"].as_str(),
            ),
        );
        println!("{name}: {ours:?}");
        if ours != theirs {
            wrong.push(format!("{name}: ours {ours:?}, the row's {theirs:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A payment over a coin proven before Genesis is not judged, naming that
/// spend, wherever the verifier stopped after it: at the coin's own script, at
/// a later input, at a transaction that rests on it, at a lock time or at the
/// host's work bound. A refusal the verifier met ahead of it stands.
#[tokio::test]
async fn a_payment_that_spends_a_coin_proven_before_genesis_is_not_judged() {
    use bsv_middleware_core::{PaymentVerdict, ReaderRefusal};
    use payment::{ANY_ERA, GENESIS, NOW};
    const FALSE: &[u8] = &[0x00];
    let old = Tx::proven(GENESIS - 1);
    let at = |lock: &[u8], lock_time| Spend {
        lock_time,
        ..Spend::plain(lock)
    };
    // The payment, its work limit, and the place and input of the spend named;
    // `None`: another answer, by its class.
    type Row = (
        &'static str,
        payment::Built,
        Option<u64>,
        Result<(usize, u32), &'static str>,
    );
    let rows: Vec<Row> = vec![
        (
            "its script passes",
            build(std::slice::from_ref(&old), 0, &at(&ANY_ERA, 0)),
            None,
            Ok((1, 0)),
        ),
        (
            "its script fails",
            build(std::slice::from_ref(&old), 0, &at(FALSE, 0)),
            None,
            Ok((1, 0)),
        ),
        (
            "past the work bound",
            build(
                std::slice::from_ref(&old),
                0,
                &at(&[0x51, 0x51, 0x51, 0x6d], 0),
            ),
            Some(1),
            Ok((1, 0)),
        ),
        (
            "a later input fails",
            over_two((GENESIS - 1, &ANY_ERA), (950_000, FALSE)),
            None,
            Ok((2, 0)),
        ),
        (
            "a transaction over it fails",
            build(&[old.clone(), Tx::over(&[0])], 1, &at(FALSE, 0)),
            None,
            Ok((1, 0)),
        ),
        (
            "a transaction over it is not final",
            build(&[old.clone(), Tx::over(&[0])], 1, &at(&ANY_ERA, NOW + 1)),
            None,
            Ok((1, 0)),
        ),
        (
            "an input ahead of it fails",
            over_two((950_000, FALSE), (GENESIS - 1, &ANY_ERA)),
            None,
            Err("refused"),
        ),
        (
            "the spend itself is not final",
            build(std::slice::from_ref(&old), 0, &at(&ANY_ERA, NOW + 1)),
            None,
            Err("ERR_NOT_FINAL"),
        ),
        (
            "a coin at Genesis",
            build(&[Tx::proven(GENESIS)], 0, &at(&ANY_ERA, 0)),
            None,
            Err("taken"),
        ),
    ];
    for (name, built, work_limit, want) in rows {
        let case = built.case(name, Some(NOW));
        let headers = case.headers();
        let answer = verify_brc29_script_payment_stream_with_limits(
            &case.expected_script,
            &mut SliceSource::new(&case.bytes),
            0,
            PRICE,
            Some(&headers),
            work_limit,
            None,
            None,
        )
        .await
        .unwrap();
        let (place, input) = match want {
            Ok(named) => named,
            Err(class) => {
                assert_eq!(
                    class_of(&answer.map_err(|r| r.verdict)).to_string(),
                    class,
                    "{name}"
                );
                continue;
            }
        };
        let refusal = answer.expect_err(name);
        let PaymentVerdict::Unverifiable { reason } = &refusal.verdict else {
            panic!("{name}: {refusal:?}");
        };
        let txid = hex::encode(txid_at(&case.bytes, place));
        assert_eq!(
            reason.node_answer().expect(name).data(),
            serde_json::json!({
                "code": "ERR_NOT_JUDGED", "cause": "beforeGenesis", "txid": txid, "input": input
            }),
            "{name}"
        );
        assert!(
            matches!(&refusal.typed, Some(typed @ ReaderRefusal::NotJudged { .. })
                if typed.reason() == *reason),
            "{name}: {refusal:?}"
        );
    }
}

/// A payment with an unproven transaction whose first output's script is a
/// confiscation transaction's is not judged, naming that transaction, through
/// every door.
#[tokio::test]
async fn a_payment_with_an_unproven_confiscation_transaction_is_not_judged() {
    use payment::NOW;
    let confiscation = [0x00, 0x6a, 0x04, 0x63, 0x66, 0x74, 0x78];
    let built = build(
        &[Tx::proven(950_000), Tx::over(&[0])],
        1,
        &Spend::plain(&confiscation),
    );
    let case = built.case("an unproven confiscation transaction", Some(NOW));
    let named = hex::encode(txid_at(&case.bytes, 1));
    let answer = every_door(&case.bytes, 0, PRICE, &case.roots, Ok(case.tip), None).await;
    let Err(bsv_middleware_core::PaymentVerdict::Unverifiable { reason }) = &answer else {
        panic!("{answer:?}");
    };
    assert_eq!(
        reason.node_answer().expect("a spend's answer").data(),
        serde_json::json!({
            "code": "ERR_NOT_JUDGED", "cause": "other", "txid": named, "input": 0
        })
    );
}

/// A coin of a proven confiscation transaction matures 1,000 blocks deep, and
/// the check asks the header service for the tip that settles it: a coin that
/// deep is judged by its script; one less deep is not judged, naming the
/// spend; with no tip to be had the answer is the header service's.
#[tokio::test]
async fn a_coin_of_a_proven_confiscation_transaction_is_judged_by_the_tip() {
    use bsv_middleware_core::PaymentVerdict;
    const CONFISCATION: &[u8] = &[0x00, 0x6a, 0x04, 0x63, 0x66, 0x74, 0x78];
    const TRUE: &[u8] = &payment::ANY_ERA;
    const FALSE: &[u8] = &[0x00];
    for height in [800_000, 950_000] {
        // The confiscation transaction, and the subject over its output 1.
        let spends = |lock| {
            let txs = [
                Written::proven(height, vec![(0, CONFISCATION), (PRICE, lock)]),
                Written::over(vec![(0, 1)], vec![]),
            ];
            written(&txs, &[0, 1])
        };
        let ask = |built: payment::Built, tip| async move {
            let case = built.case("a confiscation transaction's coin", None);
            every_door(&case.bytes, 0, PRICE, &case.roots, tip, None).await
        };
        // The next block is the coin's 1,000th.
        let deep = height + 999;
        let class = |answer| class_of(&answer).to_string();
        assert_eq!(class(ask(spends(TRUE), Ok(Some(deep))).await), "taken");
        assert_eq!(class(ask(spends(FALSE), Ok(Some(deep))).await), "refused");
        let named = hex::encode(txid_at(&spends(TRUE).bytes, 1));
        for (tip, cause, server_side) in [
            (Ok(Some(deep - 1)), "other", false),
            (Ok(None), "needsTip", true),
            (Err(()), "needsTip", true),
        ] {
            let answer = ask(spends(TRUE), tip).await;
            let Err(PaymentVerdict::Unverifiable { reason }) = &answer else {
                panic!("{height} {tip:?}: {answer:?}");
            };
            assert_eq!(
                reason.node_answer().expect("a spend's answer").data(),
                serde_json::json!({
                    "code": "ERR_NOT_JUDGED", "cause": cause, "txid": named, "input": 0
                }),
                "{height} {tip:?}"
            );
            assert_eq!(reason.is_server_side(), server_side, "{height} {tip:?}");
        }
    }
}

/// A payment that writes a transaction ahead of one it spends is judged in
/// the order its creators are read, proven ones too: the first spend met,
/// refused or of a coin proven before Genesis, is the answer.
#[tokio::test]
async fn a_payment_written_out_of_order_is_answered_at_the_first_spend_its_creators_allow() {
    use payment::{ANY_ERA, GENESIS, NOW};
    const FALSE: &[u8] = &[0x00];
    const COINS: u64 = 10 * PRICE;
    let proven = |height, lock| Written::proven(height, vec![(COINS, lock)]);
    let over = |spends| Written::over(spends, vec![(2 * PRICE, &ANY_ERA[..])]);
    // 0 is proven before Genesis, 1 holds a coin whose script fails, 2 one
    // whose script passes.
    let coins = [
        proven(GENESIS - 1, &ANY_ERA[..]),
        proven(950_000, FALSE),
        proven(950_001, &ANY_ERA[..]),
    ];
    let with = |first, second| {
        let mut txs = coins.to_vec();
        txs.extend([
            over(first),
            over(second),
            Written::over(vec![(3, 0), (4, 0)], vec![]),
        ]);
        // 3 is written ahead of 2, which it spends.
        written(&txs, &[0, 1, 3, 4, 2, 5])
    };
    // 3 waits for 2 and fails; 4, over the coin before Genesis, is met first.
    let case = with(vec![(1, 0), (2, 0)], vec![(0, 0)]).case("met first", Some(NOW));
    let answer = every_door(&case.bytes, 0, PRICE, &case.roots, Ok(case.tip), None).await;
    let Err(bsv_middleware_core::PaymentVerdict::Unverifiable { reason }) = &answer else {
        panic!("{answer:?}");
    };
    assert_eq!(
        reason.node_answer().expect("a spend's answer").data(),
        serde_json::json!({
            "code": "ERR_NOT_JUDGED", "cause": "beforeGenesis",
            "txid": hex::encode(txid_at(&case.bytes, 3)), "input": 0
        })
    );
    // 3, over the coin before Genesis, waits for 2; 4 fails and is met first.
    let case = with(vec![(0, 0), (2, 0)], vec![(1, 0)]).case("met after", Some(NOW));
    let named = hex::encode(txid_at(&case.bytes, 3));
    let answer = every_door(&case.bytes, 0, PRICE, &case.roots, Ok(case.tip), None).await;
    assert_eq!(class_of(&answer).to_string(), "refused");
    let Err(bsv_middleware_core::PaymentVerdict::Unverifiable { reason }) = &answer else {
        panic!("{answer:?}");
    };
    assert_eq!(
        reason.node_answer().expect("a spend's answer").txid,
        named,
        "{answer:?}"
    );
}

/// A transaction of a payment [`written`]: the height of its proof, if it
/// carries one; the coins it spends, each a transaction of the payment and an
/// output of it; and its outputs, none for the subject, which pays the server.
#[derive(Clone)]
struct Written {
    proven: Option<u32>,
    spends: Vec<(usize, u32)>,
    outputs: Vec<(u64, Vec<u8>)>,
}

impl Written {
    fn proven(height: u32, outputs: Vec<(u64, &[u8])>) -> Self {
        Self {
            proven: Some(height),
            ..Self::over(vec![], outputs)
        }
    }
    fn over(spends: Vec<(usize, u32)>, outputs: Vec<(u64, &[u8])>) -> Self {
        let outputs = outputs.into_iter().map(|(v, l)| (v, l.to_vec()));
        Self {
            proven: None,
            spends,
            outputs: outputs.collect(),
        }
    }
}

/// The payment of `txs` (each after those it spends, the subject last), its
/// transactions written in `order`.
fn written(txs: &[Written], order: &[usize]) -> payment::Built {
    use bsv_sdk::primitives::{sha256d, to_var_int};
    use payment::{raw_tx, server_script, ANY_ERA};
    let (mut bumps, mut roots) = (vec![], vec![]);
    let (mut entries, mut ids) = (Vec::<Vec<u8>>::new(), Vec::<[u8; 32]>::new());
    let mut subject = vec![];
    for (k, tx) in txs.iter().enumerate() {
        let inputs: Vec<_> = if tx.spends.is_empty() {
            vec![([0xA0 + k as u8; 32], 0, vec![])]
        } else {
            let spent = tx.spends.iter();
            spent.map(|(t, vout)| (ids[*t], *vout, vec![])).collect()
        };
        let outputs = if tx.outputs.is_empty() {
            vec![(PRICE, server_script())]
        } else {
            // One output more keeps the transaction off 64 bytes.
            let mut outputs = tx.outputs.clone();
            outputs.push((0, ANY_ERA.to_vec()));
            outputs
        };
        let raw = raw_tx(1, &inputs, &outputs);
        let id = sha256d(&raw);
        let mut entry = vec![0];
        if let Some(height) = tx.proven {
            entry = vec![1, roots.len() as u8];
            bumps.extend(to_var_int(u64::from(height)));
            bumps.extend([1, 1, 0, 2]);
            bumps.extend(id);
            let mut shown = id;
            shown.reverse();
            roots.push((height, hex::encode(shown)));
        }
        entry.extend(&raw);
        entries.push(entry);
        ids.push(id);
        subject = raw;
    }
    let mut bytes = 0x0101_0101u32.to_le_bytes().to_vec();
    bytes.extend(sha256d(&subject));
    bytes.extend(0xEFBE_0002u32.to_le_bytes());
    bytes.push(roots.len() as u8);
    bytes.extend(bumps);
    bytes.push(order.len() as u8);
    for k in order {
        bytes.extend(&entries[*k]);
    }
    payment::Built {
        bytes,
        subject,
        lock: vec![],
        roots,
    }
}

/// A payment of two inputs, each a coin of its own transaction: the height
/// that transaction is proven at and the coin's lock.
fn over_two(first: (u32, &[u8]), second: (u32, &[u8])) -> payment::Built {
    use bsv_sdk::primitives::{sha256d, to_var_int};
    use payment::{raw_tx, server_script, ANY_ERA};
    let (mut bumps, mut entries, mut inputs, mut roots) = (vec![], vec![], vec![], vec![]);
    for (k, (height, lock)) in [first, second].into_iter().enumerate() {
        // A second output keeps the transaction off 64 bytes.
        let raw = raw_tx(
            1,
            &[([0xA0 + k as u8; 32], 0, vec![])],
            &[(PRICE, lock.to_vec()), (0, ANY_ERA.to_vec())],
        );
        let id = sha256d(&raw);
        bumps.extend(to_var_int(u64::from(height)));
        bumps.extend([1, 1, 0, 2]);
        bumps.extend(id);
        entries.extend([1, k as u8]);
        entries.extend(raw);
        inputs.push((id, 0, vec![]));
        let mut shown = id;
        shown.reverse();
        roots.push((height, hex::encode(shown)));
    }
    let subject = raw_tx(1, &inputs, &[(PRICE, server_script())]);
    let bytes = [
        &0x0101_0101u32.to_le_bytes()[..],
        &sha256d(&subject),
        &0xEFBE_0002u32.to_le_bytes(),
        &[2],
        &bumps,
        &[3],
        &entries,
        &[0],
        &subject,
    ]
    .concat();
    payment::Built {
        bytes,
        subject,
        lock: vec![],
        roots,
    }
}

/// The txid (display order) of the transaction written at `place`.
fn txid_at(bytes: &[u8], place: usize) -> [u8; 32] {
    let beef = bsv_sdk::transaction::Beef::from_binary(bytes).unwrap();
    beef.txs()[place].txid().to_display_bytes()
}
