//! Payments over a coin made before Genesis, and over the coins nearest it:
//! which are not judged, naming which spend, and which are judged. One set of
//! payments for both targets: `core/tests/node_word.rs` runs it natively and
//! `tests/workerd` in an isolate.

use bsv_middleware_core::conformance::payment::{
    raw_tx, sender, server_script, Built, Case, ANY_ERA, GENESIS, NOW, PREFIX, PRICE, SERVER_KEY,
    SUFFIX,
};
use bsv_middleware_core::{
    verify_brc29_payment_stream_with_limits, verify_brc29_script_payment_stream_with_limits,
    ChainParams, PaymentVerdict, ReaderRefusal, SliceSource,
};
use bsv_sdk::primitives::{sha256d, to_var_int};

/// A script that fails.
const FALSE: &[u8] = &[0x00];
/// A height after Chronicle's activation.
const NEW: u32 = 950_000;

/// A transaction of a payment: the height of the proof that carries it, if
/// one does; the coins it spends, each a transaction of the payment and an
/// output of it; and its outputs' amounts and locks.
#[derive(Clone)]
pub struct Written {
    pub proven: Option<u32>,
    pub spends: Vec<(usize, u32)>,
    pub outputs: Vec<(u64, Vec<u8>)>,
}

/// An unproven transaction; one with no output is the subject, which pays the
/// server.
pub fn over(spends: &[(usize, u32)], outputs: &[(u64, &[u8])]) -> Written {
    Written {
        proven: None,
        spends: spends.to_vec(),
        outputs: outputs.iter().map(|(v, l)| (*v, l.to_vec())).collect(),
    }
}

/// A transaction a proof at `height` carries, spending nothing of the payment.
pub fn proven(height: u32, outputs: &[(u64, &[u8])]) -> Written {
    Written {
        proven: Some(height),
        ..over(&[], outputs)
    }
}

/// How an entry of the bundle gives a transaction.
#[derive(Clone, Copy)]
pub enum Entry {
    /// Its bytes, naming its proof where a proof carries it.
    Whole(usize),
    /// Its bytes, naming no proof though one of the bundle carries it.
    Unnamed(usize),
    /// Its id alone.
    Id(usize),
}
use Entry::{Id, Unnamed, Whole};

/// The payment of `txs` (each after those it spends, the subject last),
/// written as `entries` say; and each transaction's id (display hex).
pub fn written(txs: &[Written], entries: &[Entry]) -> (Built, Vec<String>) {
    let shown = |id: &[u8; 32]| hex::encode(id.iter().rev().copied().collect::<Vec<_>>());
    let (mut bumps, mut roots) = (vec![], vec![]);
    let (mut raws, mut named, mut ids) = (vec![], vec![], Vec::<[u8; 32]>::new());
    for (k, tx) in txs.iter().enumerate() {
        let mut inputs: Vec<_> = tx
            .spends
            .iter()
            .map(|(t, v)| (ids[*t], *v, vec![]))
            .collect();
        if inputs.is_empty() {
            inputs.push(([0xa0 + k as u8; 32], 0, vec![]));
        }
        let mut outputs = tx.outputs.clone();
        if outputs.is_empty() {
            outputs.push((PRICE, server_script()));
        } else {
            // One output more keeps the transaction off 64 bytes.
            outputs.push((0, ANY_ERA.to_vec()));
        }
        let raw = raw_tx(1, &inputs, &outputs);
        let id = sha256d(&raw);
        named.push(tx.proven.map(|height| {
            bumps.extend(to_var_int(u64::from(height)));
            bumps.extend([1, 1, 0, 2]);
            bumps.extend(id);
            roots.push((height, shown(&id)));
            roots.len() as u8 - 1
        }));
        raws.push(raw);
        ids.push(id);
    }
    let subject = raws.last().expect("a subject").clone();
    let mut bytes = 0x0101_0101u32.to_le_bytes().to_vec();
    bytes.extend(sha256d(&subject));
    bytes.extend(0xEFBE_0002u32.to_le_bytes());
    bytes.push(roots.len() as u8);
    bytes.extend(bumps);
    bytes.push(entries.len() as u8);
    for entry in entries {
        match *entry {
            Whole(k) => {
                bytes.extend(named[k].map_or(vec![0], |bump| vec![1, bump]));
                bytes.extend(&raws[k]);
            }
            Unnamed(k) => {
                bytes.push(0);
                bytes.extend(&raws[k]);
            }
            Id(k) => {
                bytes.push(2);
                bytes.extend(ids[k]);
            }
        }
    }
    let built = Built {
        bytes,
        subject,
        lock: vec![],
        roots,
    };
    (built, ids.iter().map(shown).collect())
}

/// What a payment is answered: taken, refused at a transaction's input, or
/// not judged before Genesis at one.
#[derive(Clone, Copy)]
pub enum Want {
    Taken,
    Refused(usize, u32),
    NotJudged(usize, u32),
}

/// A payment, its answer, and each of its transactions' ids.
pub struct Row {
    pub case: Case,
    pub want: Want,
    pub ids: Vec<String>,
}

/// Every payment, in order.
pub fn rows() -> Vec<Row> {
    use Want::{NotJudged, Refused, Taken};
    const COINS: u64 = 10 * PRICE;
    let coin = |height, lock| proven(height, &[(COINS, lock)]);
    let any = &ANY_ERA[..];
    let old = coin(GENESIS - 1, any);
    let link = |spends: &[(usize, u32)]| over(spends, &[(2 * PRICE, any)]);
    let subject = |spends: &[(usize, u32)]| over(spends, &[]);
    let mined = |height, spends: &[(usize, u32)]| Written {
        proven: Some(height),
        ..link(spends)
    };
    // A transaction a proof before Genesis carries, though it spends a coin of
    // a later block.
    let carried = mined(600_000, &[(0, 0)]);
    // 0 is proven before Genesis; 1 holds a coin whose script fails; 3, which
    // a proof carries, spends 0; 4 spends 1; 5 is the subject over both.
    let two = |third: &[(usize, u32)], fourth: &[(usize, u32)]| {
        vec![
            old.clone(),
            coin(NEW, FALSE),
            coin(NEW + 1, any),
            mined(NEW + 2, third),
            link(fourth),
            subject(&[(3, 0), (4, 0)]),
        ]
    };
    let main = ChainParams::mainnet;
    let regtest = ChainParams::regtest;
    let regtest_genesis = regtest().genesis_height;
    let one = |coin: Written| (vec![coin, subject(&[(0, 0)])], vec![Whole(0), Whole(1)]);
    let at = |(txs, entries), name: &'static str, want| (name, txs, entries, main(), want);
    let of = |chain, (txs, entries), name: &'static str, want| (name, txs, entries, chain, want);
    let table = vec![
        // A coin its own entry proves.
        at(one(old.clone()), "a coin before Genesis", NotJudged(1, 0)),
        at(
            one(coin(GENESIS - 1, FALSE)),
            "a coin before Genesis whose script fails",
            NotJudged(1, 0),
        ),
        at(
            (
                vec![old.clone(), coin(NEW, FALSE), subject(&[(0, 0), (1, 0)])],
                vec![Whole(0), Whole(1), Whole(2)],
            ),
            "a coin before Genesis ahead of an input that fails",
            NotJudged(2, 0),
        ),
        at(
            (
                vec![coin(NEW, FALSE), old.clone(), subject(&[(0, 0), (1, 0)])],
                vec![Whole(0), Whole(1), Whole(2)],
            ),
            "an input that fails ahead of a coin before Genesis",
            Refused(2, 0),
        ),
        // Written as unproven, or by its id beside its bytes.
        at(
            (
                vec![coin(NEW, any), carried.clone(), subject(&[(1, 0)])],
                vec![Whole(0), Unnamed(1), Whole(2)],
            ),
            "a coin before Genesis whose entry names no proof",
            NotJudged(2, 0),
        ),
        at(
            (
                vec![coin(NEW, any), carried, subject(&[(1, 0)])],
                vec![Whole(0), Unnamed(1), Whole(1), Whole(2)],
            ),
            "a coin before Genesis whose first entry names no proof and whose second does",
            NotJudged(2, 0),
        ),
        at(
            (
                two(&[(0, 0)], &[(1, 0), (2, 0)]),
                vec![
                    Whole(0),
                    Whole(1),
                    Whole(2),
                    Id(3),
                    Unnamed(3),
                    Whole(4),
                    Whole(5),
                ],
            ),
            "its spender by id, then whole, ahead of an input that fails",
            NotJudged(3, 0),
        ),
        at(
            (
                two(&[(0, 0), (2, 0)], &[(1, 0)]),
                vec![
                    Whole(0),
                    Whole(1),
                    Unnamed(3),
                    Id(3),
                    Whole(2),
                    Whole(4),
                    Whole(5),
                ],
            ),
            "its spender whole and waiting, then by id, ahead of an input that fails",
            NotJudged(3, 0),
        ),
        at(
            (
                vec![old.clone(), mined(NEW, &[(0, 0)]), subject(&[(1, 0)])],
                vec![Whole(0), Id(1), Unnamed(1), Whole(2)],
            ),
            "its spender by id, then whole, and no input that fails",
            NotJudged(1, 0),
        ),
        at(
            (
                vec![old.clone(), subject(&[(0, 0)])],
                vec![Id(0), Whole(0), Whole(1)],
            ),
            "a coin before Genesis by its creator's id, then whole",
            NotJudged(1, 0),
        ),
        // At Genesis and after.
        at(one(coin(GENESIS, any)), "a coin at Genesis", Taken),
        at(
            one(coin(GENESIS, FALSE)),
            "a coin at Genesis whose script fails",
            Refused(1, 0),
        ),
        at(one(coin(NEW, any)), "a coin after Chronicle", Taken),
        // A coin with no proof.
        at(
            (
                vec![coin(GENESIS, any), link(&[(0, 0)]), subject(&[(1, 0)])],
                vec![Whole(0), Whole(1), Whole(2)],
            ),
            "an unproven coin over one at Genesis",
            Taken,
        ),
        at(
            (
                vec![old, link(&[(0, 0)]), subject(&[(1, 0)])],
                vec![Whole(0), Whole(1), Whole(2)],
            ),
            "an unproven coin over one before Genesis",
            NotJudged(1, 0),
        ),
        // Another network's Genesis.
        of(
            regtest(),
            one(coin(regtest_genesis - 1, any)),
            "regtest: a coin before its Genesis",
            NotJudged(1, 0),
        ),
        of(
            regtest(),
            one(coin(regtest_genesis, any)),
            "regtest: a coin at its Genesis",
            Taken,
        ),
        // The host's own setting does not turn it off.
        of(
            main().with_pre_genesis_coins_not_judged(false),
            one(coin(GENESIS - 1, any)),
            "parameters that say to judge such a coin",
            NotJudged(1, 0),
        ),
    ];
    let row = |(name, txs, entries, chain, want): (&str, Vec<Written>, Vec<Entry>, _, _)| {
        let (built, ids) = written(&txs, &entries);
        let mut case = built.case(name, Some(NOW));
        case.chain = chain;
        Row { case, want, ids }
    };
    table.into_iter().map(row).collect()
}

/// Every payment through the door that takes the server's key and the door
/// that takes the expected script: its name, what it was answered, and what is
/// wanted.
pub async fn answers() -> Vec<(String, String, String)> {
    let mut answers = Vec::new();
    for Row { case, want, ids } in rows() {
        let headers = case.headers();
        let by_script = verify_brc29_script_payment_stream_with_limits(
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
        .expect("a slice is no fault");
        let by_key = verify_brc29_payment_stream_with_limits(
            SERVER_KEY,
            &sender(),
            PREFIX,
            SUFFIX,
            &mut SliceSource::new(&case.bytes),
            0,
            PRICE,
            Some(&headers),
            None,
            None,
            None,
        )
        .await
        .expect("a slice is no fault");
        let got = match &by_script {
            Ok(_) => "taken".to_string(),
            // The verifier's own answer, not one made beside it.
            Err(refusal)
                if !matches!(
                    &refusal.typed,
                    Some(ReaderRefusal::NotJudged { .. } | ReaderRefusal::Spend { .. })
                ) =>
            {
                format!("{refusal:?}")
            }
            Err(refusal) => match &refusal.verdict {
                PaymentVerdict::Unverifiable { reason } => reason
                    .node_answer()
                    .map_or_else(|| format!("{reason:?}"), |answer| answer.data().to_string()),
                other => format!("{other:?}"),
            },
        };
        let got = if by_script.map_err(|r| r.verdict) == by_key {
            got
        } else {
            format!("{got}, and the key's door {by_key:?}")
        };
        let want = match want {
            Want::Taken => "taken".to_string(),
            Want::Refused(k, input) => serde_json::json!({
                "code": "ERR_SPEND_REFUSED", "txid": ids[k], "input": input
            })
            .to_string(),
            Want::NotJudged(k, input) => serde_json::json!({
                "code": "ERR_NOT_JUDGED", "cause": "beforeGenesis", "txid": ids[k], "input": input
            })
            .to_string(),
        };
        answers.push((case.name, got, want));
    }
    answers
}
