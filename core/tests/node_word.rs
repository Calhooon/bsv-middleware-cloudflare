//! The exported payment check judges a payment's scripts under the node's
//! word of the spend's era, and settles an unproven coin's era by the
//! interval its creator's height can lie in.
//!
//! Each payment is a real Atomic BEEF judged by the exported check; the
//! node's side is the library's one-input door under the standard word at
//! the coin's true height.

#[path = "support/node_word_cases.rs"]
mod cases;

use cases::*;

fn node_class(n: &Node) -> String {
    match n {
        Node::Pass => "pass".into(),
        Node::Fail => "fail".into(),
        Node::NotJudged(c) => format!("not judged ({c})"),
    }
}

/// Every rule the node's word decides by the era or the forks, in both
/// directions: the check's verdict, the node's, and the row's.
#[tokio::test]
async fn every_rule_the_node_word_decides_in_both_directions() {
    let mut table = Vec::new();
    let mut wrong = Vec::new();
    for d in node_word_rules() {
        let b = build(&[Tx::proven(d.coin)], 0, &d.spend);
        let got = class(&check(&b, Some(NOW)).await);
        let node = node_class(&node(&b, Some(d.coin), NOW));
        table.push(format!("| {} | {} | {} | {} |", d.name, got, node, d.want));
        if got != d.want {
            wrong.push(format!("{}: the check {got}, the row {}", d.name, d.want));
        }
    }
    println!(
        "| rule | check | node | row |\n|---|---|---|---|\n{}",
        table.join("\n")
    );
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The stack's ten coin-era rows through the exported check.
#[tokio::test]
async fn the_stacks_coin_era_rows_through_the_check() {
    let file: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
    let rows = file["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 10);
    let mut table = Vec::new();
    let mut wrong = Vec::new();
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let want = row_verdict(row);
        let Some((b, tip)) = row_payment(row) else {
            table.push(format!(
                "| {name} | (not a payment this check reads) | {want} |"
            ));
            continue;
        };
        let got = class(&check(&b, tip).await);
        table.push(format!("| {name} | {got} | {want} |"));
        if got != want {
            wrong.push(format!("{name}: the check {got}, the row {want}"));
        }
    }
    println!(
        "| row | check | row's verdict |\n|---|---|---|\n{}",
        table.join("\n")
    );
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The two locks the eras read differently, on an unproven coin over a
/// creator proven on each side of Chronicle.
#[tokio::test]
async fn the_two_era_locks_on_an_unproven_coin() {
    let mut table = Vec::new();
    let mut wrong = Vec::new();
    for (name, lock, proven, want) in era_locks() {
        let b = build(
            &[Tx::proven(proven), Tx::over(&[0])],
            1,
            &Spend::plain(&lock),
        );
        let got = class(&check(&b, Some(NOW)).await);
        let older = node_class(&node(&b, Some(proven + 1), NOW));
        let unmined = node_class(&node(&b, None, NOW));
        table.push(format!("| {name} | {got} | {older} | {unmined} | {want} |"));
        if got != want {
            wrong.push(format!("{name}: the check {got}, the row {want}"));
        }
    }
    println!(
        "| lock | check | node, coin mined just after its creator | node, coin unmined | row |\n|---|---|---|---|---|\n{}",
        table.join("\n")
    );
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

fn verdict_of_node(n: &Node) -> String {
    match n {
        Node::Pass => "taken".into(),
        Node::Fail => "refused".into(),
        Node::NotJudged(c) if c.starts_with("PreGenesis") => "not judged (beforeGenesis)".into(),
        Node::NotJudged(c) => format!("not judged ({c})"),
    }
}

/// Property (i): every rule of the rule table, its coin proven on
/// both sides of each era boundary, the spend on both sides of Chronicle:
/// where the coin's era is settled (a proven coin), the check's verdict is
/// the node's word.
#[tokio::test]
async fn where_the_coins_era_is_settled_the_check_is_the_node() {
    let coins = [GENESIS - 1, GENESIS, CHRONICLE - 1, CHRONICLE];
    let tips = [CHRONICLE - 2, CHRONICLE - 1, NOW];
    let mut cases = 0;
    let mut wrong = Vec::new();
    for d in node_word_rules() {
        for coin in coins {
            for tip in tips {
                let b = build(&[Tx::proven(coin)], 0, &d.spend);
                let got = class(&check(&b, Some(tip)).await);
                // The spend is above the coin's proof: the node's tip is no
                // lower than the coin's height.
                let node = verdict_of_node(&node(&b, Some(coin), tip.max(coin)));
                cases += 1;
                if got != node {
                    wrong.push(format!(
                        "{} coin {coin} tip {tip}: the check {got}, the node {node}",
                        d.name
                    ));
                }
            }
        }
    }
    println!(
        "settled eras: {cases} cases, the check equal to the node's word in each; {} through every door",
        DOORS_COMPARED.with(|n| n.get())
    );
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert_eq!(cases, 8 * 4 * 3);
}

/// Every lock the tests name: the rule table's spends and the era
/// locks.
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
/// coin proven at `floor`, for every true height the coin can have (the
/// floor, each boundary inside the interval, the spend): the check never
/// takes what the node at that height refuses, and takes exactly where
/// every reading passes and none lies before Genesis.
#[tokio::test]
async fn over_every_true_height_the_check_never_takes_what_the_node_refuses() {
    let floors = [
        GENESIS - 1,
        GENESIS,
        900_000,
        CHRONICLE - 1,
        CHRONICLE,
        950_000,
    ];
    let tips = [CHRONICLE - 2, CHRONICLE + 5, NOW];
    let (mut cases, mut heights) = (0, 0);
    let mut wrong = Vec::new();
    for (name, spend) in every_spend() {
        for floor in floors {
            for tip in tips.into_iter().filter(|t| *t >= floor) {
                let b = build(&[Tx::proven(floor), Tx::over(&[0])], 1, &spend);
                let got = class(&check(&b, Some(tip)).await);
                let ceiling = tip + 1;
                let mut trues: Vec<u32> = [floor, floor + 1, GENESIS - 1, GENESIS]
                    .into_iter()
                    .chain([CHRONICLE - 1, CHRONICLE, ceiling])
                    .filter(|t| (floor..=ceiling).contains(t))
                    .collect();
                trues.sort_unstable();
                trues.dedup();
                let nodes: Vec<Node> = trues.iter().map(|t| node(&b, Some(*t), tip)).collect();
                heights += trues.len();
                cases += 1;
                let every_pass = nodes.iter().all(|n| *n == Node::Pass);
                let taken = got == "taken";
                if taken && !every_pass {
                    wrong.push(format!(
                        "{name} floor {floor} tip {tip}: taken where the node refuses at a height of {trues:?}: {nodes:?}"
                    ));
                }
                if every_pass && floor >= GENESIS && !taken {
                    wrong.push(format!(
                        "{name} floor {floor} tip {tip}: {got} where every height passes"
                    ));
                }
                if floor < GENESIS && got != "not judged (beforeGenesis)" {
                    wrong.push(format!(
                        "{name} floor {floor} tip {tip}: {got} before Genesis"
                    ));
                }
            }
        }
    }
    println!(
        "unsettled eras: {cases} payments over {heights} true heights; {} through every door",
        DOORS_COMPARED.with(|n| n.get())
    );
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Property (iv): with no header source, no payment is judged at all: every
/// one, an unproven coin's among them, is `NoHeaderService`, never taken.
#[tokio::test]
async fn with_no_header_source_nothing_is_taken() {
    let mut cases = 0;
    for (_, spend) in every_spend() {
        for floor in [900_000, 950_000] {
            let b = build(&[Tx::proven(floor), Tx::over(&[0])], 1, &spend);
            let answer = bsv_middleware_core::verify_brc29_payment_verified(
                SERVER_KEY,
                &sender(),
                "prefix",
                "suffix",
                &b.bytes,
                0,
                PRICE,
                None::<&Headers>,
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

/// A proof's root is confirmed before its height is used: a payment whose
/// script stores past the memory budget only in the era its proof's height
/// gives is the root mismatch where the headers carry another root, and the
/// memory decline where they carry its own.
#[tokio::test]
async fn a_proofs_root_is_confirmed_before_its_height_is_used() {
    let b = past_the_budget_in_its_proofs_era();
    assert_eq!(
        class(&check_unconfirmed(&b, Some(NOW)).await),
        "root mismatch"
    );
    let answer = check(&b, Some(NOW)).await;
    assert!(
        matches!(&answer, Err(bsv_middleware_core::PaymentVerdict::Unverifiable { reason }) if reason.is_memory_decline()),
        "{answer:?}"
    );
}

/// The door that takes the expected script answers every case as the doors
/// that take the server's key: the eight rules, the four era locks, the
/// stack's ten rows, the payment whose proof's root the headers do not
/// carry and the payment past the memory budget in its proof's era: the
/// same word, the same questions of the header source in the same order,
/// the typed value beside the word rendering to it; given another script,
/// the wrong script (`cases::every_door`, through which every test of this
/// file runs its payments).
#[tokio::test]
async fn the_script_door_answers_every_case_as_the_key_doors() {
    let mut payments = 0;
    for d in node_word_rules() {
        let b = build(&[Tx::proven(d.coin)], 0, &d.spend);
        let _ = check(&b, Some(NOW)).await;
        payments += 1;
    }
    for (_, lock, proven, _) in era_locks() {
        let b = build(
            &[Tx::proven(proven), Tx::over(&[0])],
            1,
            &Spend::plain(&lock),
        );
        let _ = check(&b, Some(NOW)).await;
        payments += 1;
    }
    let file: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
    let mut rows = 0;
    for row in file["rows"].as_array().unwrap() {
        if let Some((b, tip)) = row_payment(row) {
            let _ = check(&b, tip).await;
            rows += 1;
        }
    }
    let b = past_the_budget_in_its_proofs_era();
    let _ = check_unconfirmed(&b, Some(NOW)).await;
    let _ = check(&b, Some(NOW)).await;
    payments += 2;
    // Each with no tip named and with a tip the source cannot answer.
    for tip in [Ok(None), Err(())] {
        for d in node_word_rules() {
            let b = build(&[Tx::proven(d.coin)], 0, &d.spend);
            let _ = every_door(&b.bytes, 0, PRICE, &b.roots, tip, None).await;
        }
    }
    let compared = DOORS_COMPARED.with(|n| n.get());
    let seen = TYPED_SEEN.with(|s| s.borrow().clone());
    println!(
        "script door: {payments} cases and {rows} rows a payment, {compared} payments through every door; typed values beside the word: {} ({:?})",
        seen.len(),
        seen.iter().fold(std::collections::BTreeMap::new(), |mut m, k| {
            *m.entry(*k).or_insert(0) += 1;
            m
        })
    );
    assert_eq!(payments, 8 + 4 + 2);
    assert_eq!(compared, payments + rows + 16);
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
