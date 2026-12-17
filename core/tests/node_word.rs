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
