//! The payments whose own proofs decide what a refusal of one of their
//! transactions is: a transaction the payment shows is mined, and an output
//! that pays a script hash.

use std::future::Future;

use bsv_sdk::primitives::{sha256d, to_var_int};

use super::{
    bump_of, display, raw_tx, server_script, Built, Case, Class, Input, Report, ANY_ERA, GENESIS,
    NOW, PRICE, SATS,
};

/// A lock every era passes.
const ANY: &[u8] = &ANY_ERA;

/// A push of one byte written longer than it need be: a script the relay
/// rules refuse and a block may hold.
const NOT_MINIMAL: &[u8] = &[0x01, 0x01];

/// An output that pays a script hash.
const SCRIPT_HASH: &[u8] = &[
    0xa9, 0x14, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 0x87,
];

/// How an entry stands to its proof.
#[derive(Clone, Copy)]
enum Proof {
    /// No proof carries it.
    None,
    /// The entry names the proof at this height that carries it.
    Named(u32),
    /// The proof at this height carries it, and the entry does not name it.
    Unnamed(u32),
    /// The entry is the transaction's id alone, the proof at this height
    /// carrying it.
    IdAlone(u32),
}

use Proof::{IdAlone, Named, None as Bare, Unnamed};

/// One transaction: the outputs it spends (a place in the payment, an
/// output; none: a coin from outside), its outputs' locks and its proof.
struct T(&'static [(usize, u32)], Vec<&'static [u8]>, Proof);

/// The Atomic BEEF of `set`, written in its order, the payment last, paying
/// the server at its output 0 ahead of the outputs `set` gives it. Each
/// transaction's outputs hold a quarter of what the one before it does.
fn payment(set: &[T]) -> Built {
    let (mut bumps, mut roots, mut entries) = (Vec::new(), Vec::new(), Vec::new());
    let mut ids: Vec<[u8; 32]> = Vec::new();
    let mut subject = Vec::new();
    for (k, T(spends, locks, proof)) in set.iter().enumerate() {
        let last = k + 1 == set.len();
        let mut inputs: Vec<Input> = spends
            .iter()
            .map(|(of, vout)| (ids[*of], *vout, Vec::new()))
            .collect();
        if inputs.is_empty() {
            inputs.push(([0xA0 + k as u8; 32], 0, Vec::new()));
        }
        let mut outputs: Vec<(u64, Vec<u8>)> = locks
            .iter()
            .map(|lock| (SATS >> (2 * k), lock.to_vec()))
            .collect();
        if last {
            outputs.insert(0, (PRICE, server_script()));
        }
        let raw = raw_tx(1, &inputs, &outputs);
        let id = sha256d(&raw);
        let height = match proof {
            Bare => None,
            Named(h) | Unnamed(h) | IdAlone(h) => Some(*h),
        };
        if let Some(height) = height {
            bumps.push(bump_of(height, id));
            roots.push((height, display(id)));
        }
        let mut entry = match proof {
            Named(_) => [vec![1], to_var_int(bumps.len() as u64 - 1)].concat(),
            Bare | Unnamed(_) => vec![0],
            IdAlone(_) => vec![2],
        };
        match proof {
            IdAlone(_) => entry.extend_from_slice(&id),
            _ => entry.extend_from_slice(&raw),
        }
        entries.push(entry);
        ids.push(id);
        subject = raw;
    }
    let bytes = [
        0x0101_0101u32.to_le_bytes().to_vec(),
        sha256d(&subject).to_vec(),
        0xEFBE_0002u32.to_le_bytes().to_vec(),
        to_var_int(bumps.len() as u64),
        bumps.concat(),
        to_var_int(entries.len() as u64),
        entries.concat(),
    ]
    .concat();
    Built {
        bytes,
        subject,
        lock: ANY_ERA.to_vec(),
        roots,
    }
}

const MINED: &str = "not judged (other)";
const OLD: &str = "not judged (beforeGenesis)";

/// Each payment, its name and the answer wanted.
fn cases() -> Vec<(&'static str, Vec<T>, &'static str)> {
    let any = || vec![ANY];
    let two = || vec![ANY, ANY];
    let three = || vec![ANY, ANY, ANY];
    let hash = || vec![SCRIPT_HASH, ANY];
    // A coin, an ancestor that spends it, and the payment over the
    // ancestor's output 1.
    let line = |coin: &'static [u8], at: Proof, ancestor: Proof| {
        vec![
            T(&[], vec![coin], at),
            T(&[(0, 0)], two(), ancestor),
            T(&[(1, 1)], vec![], Bare),
        ]
    };
    // The same, the payment also over a proven spend of the ancestor's
    // output 0.
    let shown = |coin: &'static [u8]| {
        vec![
            T(&[], vec![coin], Named(950_000)),
            T(&[(0, 0)], two(), Bare),
            T(&[(1, 0)], any(), Named(950_100)),
            T(&[(1, 1), (2, 0)], vec![], Bare),
        ]
    };
    let paying = |locks: Vec<&'static [u8]>, at: Proof, ancestor: Proof| {
        vec![
            T(&[], any(), at),
            T(&[(0, 0)], locks, ancestor),
            T(&[(1, 1)], vec![], Bare),
        ]
    };
    let itself = |at: Proof| vec![T(&[], any(), at), T(&[(0, 0)], vec![SCRIPT_HASH], Bare)];
    vec![
        (
            "a refused ancestor that a proven parent of the payment rests on",
            shown(NOT_MINIMAL),
            MINED,
        ),
        (
            "the same ancestor, its scripts sound",
            shown(ANY),
            "taken",
        ),
        (
            "the same ancestor, no proof above it",
            line(NOT_MINIMAL, Named(950_000), Bare),
            "refused",
        ),
        (
            "the same ancestor with its own proof",
            line(NOT_MINIMAL, Named(950_000), Named(950_100)),
            "taken",
        ),
        (
            "the same ancestor, a proof carrying it that its entry does not name",
            line(NOT_MINIMAL, Named(950_000), Unnamed(950_100)),
            MINED,
        ),
        (
            "a refused ancestor two transactions below the proven one",
            vec![
                T(&[], vec![NOT_MINIMAL], Named(950_000)),
                T(&[(0, 0)], two(), Bare),
                T(&[(1, 0)], any(), Bare),
                T(&[(2, 0)], any(), Named(950_100)),
                T(&[(1, 1), (3, 0)], vec![], Bare),
            ],
            MINED,
        ),
        (
            "a refused ancestor beside one the payment shows is mined",
            vec![
                T(&[], vec![ANY, NOT_MINIMAL], Named(950_000)),
                T(&[(0, 0)], any(), Bare),
                T(&[(1, 0)], any(), Named(950_100)),
                T(&[(0, 1)], any(), Bare),
                T(&[(2, 0), (3, 0)], vec![], Bare),
            ],
            "refused",
        ),
        (
            "an ancestor pays a script hash, its coin proven before Genesis",
            paying(hash(), Named(600_000), Bare),
            OLD,
        ),
        (
            "the same, its coin a block before Genesis",
            paying(hash(), Named(GENESIS - 1), Bare),
            OLD,
        ),
        (
            "the same, its coin at Genesis",
            paying(hash(), Named(GENESIS), Bare),
            "refused",
        ),
        (
            "the same, its coin before Genesis given by its id alone",
            paying(hash(), IdAlone(600_000), Bare),
            OLD,
        ),
        (
            "the same, its coin at Genesis given by its id alone",
            paying(hash(), IdAlone(GENESIS), Bare),
            "refused",
        ),
        (
            "the same ancestor with its own proof",
            paying(hash(), Named(600_000), Named(650_000)),
            "taken",
        ),
        (
            "an ancestor pays a script hash, one coin before Genesis and one past it",
            vec![
                T(&[], any(), Named(600_000)),
                T(&[], any(), Named(650_000)),
                T(&[(0, 0), (1, 0)], hash(), Bare),
                T(&[(2, 1)], vec![], Bare),
            ],
            "refused",
        ),
        (
            "an ancestor pays a script hash, a coin past Genesis two transactions below",
            vec![
                T(&[], any(), Named(650_000)),
                T(&[(0, 0)], any(), Bare),
                T(&[(1, 0)], hash(), Bare),
                T(&[(2, 1)], vec![], Bare),
            ],
            "refused",
        ),
        (
            "an ancestor pays a script hash, its coin before Genesis, and the payment shows it mined",
            vec![
                T(&[], any(), Named(600_000)),
                T(&[(0, 0)], vec![SCRIPT_HASH, ANY, ANY], Bare),
                T(&[(1, 1)], any(), Named(650_000)),
                T(&[(1, 2), (2, 0)], vec![], Bare),
            ],
            MINED,
        ),
        (
            "an ancestor pays a script hash, its coin past Genesis, and the payment shows it mined",
            vec![
                T(&[], any(), Named(650_000)),
                T(&[(0, 0)], vec![SCRIPT_HASH, ANY, ANY], Bare),
                T(&[(1, 1)], any(), Named(950_100)),
                T(&[(1, 2), (2, 0)], vec![], Bare),
            ],
            MINED,
        ),
        (
            "the payment itself pays a script hash, its coin proven before Genesis",
            itself(Named(600_000)),
            OLD,
        ),
        (
            "the same, its coin before Genesis given by its id alone",
            itself(IdAlone(600_000)),
            OLD,
        ),
        (
            "the same, its coin at Genesis",
            itself(Named(GENESIS)),
            "refused",
        ),
        (
            "a proven transaction the payment does not rest on",
            vec![
                T(&[], vec![NOT_MINIMAL], Named(950_000)),
                T(&[(0, 0)], three(), Bare),
                T(&[(1, 0)], any(), Named(950_100)),
                T(&[(1, 1)], vec![], Bare),
            ],
            "InvalidBeef",
        ),
    ]
}

/// The cases through `door`, at [`NOW`].
pub(super) async fn own_proofs<D, F>(door: &mut D, report: &mut Report)
where
    D: FnMut(Case) -> F,
    F: Future<Output = Class>,
{
    for (name, set, want) in cases() {
        let got = door(payment(&set).case(name, Some(NOW))).await;
        report.push("own proof", name.into(), got, want.into());
    }
}
