//! The property over every form of bundle: bundles generated in every form
//! the library's reader admits, each judged by the library's stream
//! verifier alone and by a host's door.
//!
//! A form is a set of transactions written as a BEEF: Atomic, V1 or V2, and
//! now and then with no Atomic prefix; each transaction written one to three
//! times, each copy naming the BUMP that carries it or not (now and then
//! naming one that does not carry it); in V2 now and then a transaction's id
//! alone, of any transaction, anywhere; the entries in any order, so a proven
//! child is now and then written ahead of its parent and raw transactions are
//! written above a proven one; now and then a 64-byte transaction; a subject
//! that pays the server's script and one that does not. A BUMP holds one of
//! the bundle's transactions, or two or three of one block, and now and then
//! one more proves a transaction the payment does not write. Inputs unlock
//! with nothing, a push, a script that is not a push, or a real signature,
//! right and wrong. The subject now and then has a lock time and now and then
//! rests on a coinbase, each on both sides of its rule. Coins are proven on
//! both sides of each activation, and the tip is on both sides of each
//! activation or not named.
//!
//! No lock here carries an upgradable NOP: the standard word refuses one in
//! every era, so it would add nothing to a lock that fails in every era; the
//! kit's `rule` cases hold it.
//!
//! The line of judgment, for every form: with no Atomic prefix the door
//! answers `NotAtomic`; the door answers taken ONLY where the library's
//! verifier alone answers valid, the transaction the door took is the one
//! the verifier judged, it is final, every coinbase it rests on is mature,
//! and every unproven transaction it rests on passes under every era its
//! coins' intervals touch ([`crate::coin_era`]); with a header source that
//! confirms none of the form's roots, the door takes nothing. The other
//! direction is a count: the forms the verifier alone takes and the door
//! does not, by the door's class.

use std::collections::{BTreeMap, HashSet};
use std::future::Future;

use bsv_sdk::block::ChainParams;
use bsv_sdk::primitives::bsv::sighash::{
    compute_sighash_dispatched_for_signing, SighashParams, TxInput, TxOutput,
};
use bsv_sdk::primitives::{sha256d, to_var_int};
use bsv_sdk::script::Word;
use bsv_sdk::transaction::beef_stream::{AsyncStreamVerifier, ChainTip};
use bsv_sdk::transaction::{verify_input, ChainTracker, ChainTrackerError, InputRules, Verdict};

use super::{
    bump_of, display, expected_script, p2pk, push, server_script, signer, Case, Class, ANY_ERA,
    CHRONICLE, GENESIS, MTP, NEWER_ONLY, NOW, OLDER_ONLY, PRICE, SATS,
};
use crate::coin_era::{self, Creator, Era};
use crate::node_word::judging;
use crate::payment_verify::{default_stack_memory_limit, SliceSource};

/// The property's seed by default, named so a run can be repeated.
pub const EVERY_FORM_SEED: u64 = 0x0083_4C0F_0E5E_ED01;

/// The class of a payment written with no Atomic prefix.
pub(super) const NOT_ATOMIC: &str = "NotAtomic";

const V1: u32 = 0xEFBE_0001;
const V2: u32 = 0xEFBE_0002;
const ATOMIC: u32 = 0x0101_0101;

/// `OP_FALSE`: fails in every era.
const NO_ERA: [u8; 1] = [0x00];
/// `OP_1 OP_NOP OP_NOP OP_NOP`: passes in every era, four bytes.
const ANY_ERA_4: [u8; 4] = [0x51, 0x61, 0x61, 0x61];
/// `OP_0 OP_NOP OP_NOP OP_NOP`: fails in every era, four bytes.
const NO_ERA_4: [u8; 4] = [0x00, 0x61, 0x61, 0x61];

/// `OP_5 OP_EQUAL`: passes where the unlocking script leaves 5.
const LEAVES_FIVE: [u8; 2] = [0x55, 0x87];
/// The blocks a coinbase waits before it is spent.
const COINBASE_MATURITY: u32 = 100;
/// A lock time at or past this is a time, below it a height.
const LOCK_TIME_IS_A_TIME: u32 = 500_000_000;

/// A lock that passes for a coin after Chronicle only, with `n` rounds of
/// work in the branch it runs.
fn newer_only_of(n: usize) -> Vec<u8> {
    let mut s = vec![0x00, 0x63, 0x65, 0x67, 0x51];
    for _ in 0..n {
        s.extend_from_slice(&[0x76, 0xa8, 0x75]);
    }
    s.extend_from_slice(&[0x75, 0x00, 0x69, 0x68, 0x68, 0x51]);
    s
}

/// A seeded xorshift.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

/// How an input unlocks the output it spends.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Key {
    /// These bytes (none: an empty unlocking script).
    Bytes(Vec<u8>),
    /// A signature under `scope` by the key [`p2pk`] names; `wrong`: over
    /// another digest.
    Sign { scope: u32, wrong: bool },
}

/// One transaction of a set: the outputs of the set's earlier transactions
/// it spends (none: it spends a coin from outside the payment), the locks
/// of its outputs, and the height of the block that mined it with whether
/// the payment carries that proof.
#[derive(Clone, Debug)]
struct T {
    /// The transaction's version: 1, or 2 (Chronicle's rules differ).
    version: u32,
    spends: Vec<(usize, u32)>,
    /// How each of `spends` is unlocked.
    keys: Vec<Key>,
    locks: Vec<Vec<u8>>,
    mined: Option<u32>,
    carried: bool,
    /// It also spends a coin from outside the payment.
    outside: bool,
    /// It is a block's coinbase.
    coinbase: bool,
    /// Its lock time, and whether its inputs' sequences leave it in force.
    lock_time: u32,
    in_force: bool,
}

impl T {
    fn sequence(&self) -> u32 {
        if self.in_force {
            u32::MAX - 1
        } else {
            u32::MAX
        }
    }
}

/// How one copy of a transaction is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Name {
    /// Naming the BUMP that carries it.
    Named,
    /// Naming no BUMP.
    Unnamed,
    /// Naming the BUMP at this place, which does not carry it.
    Wrong(u64),
    /// Its id alone (V2).
    IdOnly,
}

/// A set written in a form; the set's last transaction is the subject.
struct Form {
    set: Vec<T>,
    salt: u32,
    copies: Vec<(usize, Name)>,
    version: u32,
    atomic: bool,
    tip: Option<u32>,
    /// A BUMP of several transactions holds half of its block; else all.
    half_a_block: bool,
    /// The height of a BUMP that proves a transaction the payment does not
    /// write, and whether it is written ahead of the others.
    stranger: Option<(u32, bool)>,
}

struct Written {
    bytes: Vec<u8>,
    raws: Vec<Vec<u8>>,
    /// Each carried proof's height and root (display hex).
    roots: Vec<(u32, String)>,
    bump_of: Vec<Option<u64>>,
    /// How many BUMPs hold several of the set's transactions.
    shared: usize,
}

/// Each output's amount: a coin from outside the payment gives `SATS`; a
/// transaction's outputs share what its inputs from the set bring.
fn values(set: &[T]) -> Vec<Vec<u64>> {
    let mut values: Vec<Vec<u64>> = Vec::new();
    for t in set {
        let brought: u64 = inputs_of(t)
            .into_iter()
            .map(|i| i.map_or(SATS, |(p, v)| values[p][v as usize]))
            .sum();
        let each = brought / t.locks.len().max(1) as u64;
        values.push(vec![each; t.locks.len()]);
    }
    values
}

/// A raw transaction: `inputs` with their unlocking scripts.
fn raw_tx(t: &T, inputs: &[([u8; 32], u32, Vec<u8>)], sats: &[u64]) -> Vec<u8> {
    let mut o = t.version.to_le_bytes().to_vec();
    o.extend(to_var_int(inputs.len() as u64));
    for (txid, vout, unlock) in inputs {
        o.extend_from_slice(txid);
        o.extend_from_slice(&vout.to_le_bytes());
        o.extend(to_var_int(unlock.len() as u64));
        o.extend_from_slice(unlock);
        o.extend_from_slice(&t.sequence().to_le_bytes());
    }
    o.extend(to_var_int(t.locks.len() as u64));
    for (lock, sats) in t.locks.iter().zip(sats) {
        o.extend_from_slice(&sats.to_le_bytes());
        o.extend(to_var_int(lock.len() as u64));
        o.extend_from_slice(lock);
    }
    o.extend_from_slice(&t.lock_time.to_le_bytes());
    o
}

/// The signature of `t`'s input `vin` under `scope`, pushed.
fn signature(
    t: &T,
    outpoints: &[([u8; 32], u32)],
    sats: &[u64],
    (vin, lock, worth): (usize, &[u8], u64),
    (scope, wrong): (u32, bool),
) -> Vec<u8> {
    let inputs: Vec<TxInput> = outpoints
        .iter()
        .map(|(txid, vout)| TxInput {
            txid: *txid,
            output_index: *vout,
            script: Vec::new(),
            sequence: t.sequence(),
        })
        .collect();
    let outputs: Vec<TxOutput> = t
        .locks
        .iter()
        .zip(sats)
        .map(|(lock, sats)| TxOutput {
            satoshis: *sats,
            script: lock.clone(),
        })
        .collect();
    let mut digest = compute_sighash_dispatched_for_signing(&SighashParams {
        version: t.version as i32,
        inputs: &inputs,
        outputs: &outputs,
        locktime: t.lock_time,
        input_index: vin,
        subscript: lock,
        satoshis: worth,
        scope,
    });
    if wrong {
        digest = sha256d(&digest);
    }
    let mut der = signer().sign(&digest).expect("signs").to_der();
    der.push(scope as u8);
    push(&der)
}

/// The coin from outside the payment that transaction `k` spends.
fn outside(salt: u32, k: usize) -> [u8; 32] {
    let mut o = [0xA0u8; 32];
    o[..4].copy_from_slice(&salt.to_le_bytes());
    o[4] = k as u8;
    o
}

/// Each transaction's inputs: the set's outputs it spends, and the coin
/// from outside where it spends one.
fn inputs_of(t: &T) -> Vec<Option<(usize, u32)>> {
    if t.spends.is_empty() {
        return vec![None];
    }
    let mut inputs: Vec<_> = t.spends.iter().map(|s| Some(*s)).collect();
    if t.outside {
        inputs.push(None);
    }
    inputs
}

fn raws(set: &[T], salt: u32) -> Vec<Vec<u8>> {
    let mut ids: Vec<[u8; 32]> = Vec::new();
    let mut raws = Vec::new();
    let values = values(set);
    for (k, t) in set.iter().enumerate() {
        let spent = inputs_of(t);
        let outpoints: Vec<([u8; 32], u32)> = spent
            .iter()
            .map(|i| match i {
                Some((p, v)) => (ids[*p], *v),
                None if t.coinbase => ([0; 32], u32::MAX),
                None => (outside(salt, k), 0),
            })
            .collect();
        let inputs: Vec<([u8; 32], u32, Vec<u8>)> = outpoints
            .iter()
            .zip(&spent)
            .enumerate()
            .map(|(vin, ((txid, vout), input))| {
                let unlock = match (input, t.keys.get(vin)) {
                    (None, _) if t.coinbase => {
                        let mut own = salt.to_le_bytes().to_vec();
                        own.push(k as u8);
                        push(&own)
                    }
                    (Some(_), Some(Key::Bytes(bytes))) => bytes.clone(),
                    (Some((p, v)), Some(Key::Sign { scope, wrong })) => signature(
                        t,
                        &outpoints,
                        &values[k],
                        (vin, &set[*p].locks[*v as usize], values[*p][*v as usize]),
                        (*scope, *wrong),
                    ),
                    _ => Vec::new(),
                };
                (*txid, *vout, unlock)
            })
            .collect();
        let raw = raw_tx(t, &inputs, &values[k]);
        ids.push(sha256d(&raw));
        raws.push(raw);
    }
    raws
}

/// A BUMP of `ids`, one to three transactions of one block, and its root
/// (display hex): the block's only transactions, or, `half`, of two the
/// first half of a block of four.
fn block(height: u32, ids: &[[u8; 32]], half: bool) -> (Vec<u8>, String) {
    let node = |left: &[u8; 32], right: &[u8; 32]| sha256d(&[*left, *right].concat());
    let mut bump = to_var_int(u64::from(height));
    let leaf = |bump: &mut Vec<u8>, at: usize, id: &[u8; 32]| {
        bump.extend_from_slice(&[at as u8, 2]);
        bump.extend_from_slice(id);
    };
    match ids {
        [a, b] => {
            bump.extend_from_slice(&[if half { 2 } else { 1 }, 2]);
            leaf(&mut bump, 0, a);
            leaf(&mut bump, 1, b);
            let mut root = node(a, b);
            if half {
                let sibling = sha256d(&root);
                bump.extend_from_slice(&[1, 1, 0]);
                bump.extend_from_slice(&sibling);
                root = node(&root, &sibling);
            }
            (bump, display(root))
        }
        [a, b, c] => {
            // The third's sibling is itself; the level above is computed.
            bump.extend_from_slice(&[2, 4]);
            for (at, id) in ids.iter().enumerate() {
                leaf(&mut bump, at, id);
            }
            bump.extend_from_slice(&[3, 1, 0]);
            (bump, display(node(&node(a, b), &node(c, c))))
        }
        one => (bump_of(height, one[0]), display(one[0])),
    }
}

fn beef(version: u32, bumps: &[Vec<u8>], entries: &[(Name, Option<u64>, &[u8])]) -> Vec<u8> {
    let mut o = version.to_le_bytes().to_vec();
    o.extend(to_var_int(bumps.len() as u64));
    for b in bumps {
        o.extend_from_slice(b);
    }
    o.extend(to_var_int(entries.len() as u64));
    for (name, bump, raw) in entries {
        match (version, name, bump) {
            (V2, Name::IdOnly, _) => {
                o.push(2);
                o.extend_from_slice(&sha256d(raw));
            }
            (V2, _, Some(i)) => {
                o.push(1);
                o.extend(to_var_int(*i));
                o.extend_from_slice(raw);
            }
            (V2, _, None) => {
                o.push(0);
                o.extend_from_slice(raw);
            }
            (_, _, Some(i)) => {
                o.extend_from_slice(raw);
                o.push(1);
                o.extend(to_var_int(*i));
            }
            (_, _, None) => {
                o.extend_from_slice(raw);
                o.push(0);
            }
        }
    }
    o
}

impl Form {
    fn write(&self) -> Written {
        let raws = raws(&self.set, self.salt);
        let mut bumps = Vec::new();
        let mut roots = Vec::new();
        let mut shared = 0;
        let stranger = |bumps: &mut Vec<Vec<u8>>, roots: &mut Vec<(u32, String)>, h: u32| {
            let id = sha256d(&[&self.salt.to_le_bytes()[..], b"not written"].concat());
            bumps.push(bump_of(h, id));
            roots.push((h, display(id)));
        };
        if let Some((h, true)) = self.stranger {
            stranger(&mut bumps, &mut roots, h);
        }
        // The carried transactions of one height are one block's, in one BUMP.
        let mut bump_of_tx = vec![None; self.set.len()];
        for k in 0..self.set.len() {
            let Some(h) = self.set[k].mined.filter(|_| self.set[k].carried) else {
                continue;
            };
            if bump_of_tx[k].is_some() {
                continue;
            }
            let of_block: Vec<usize> = (k..self.set.len())
                .filter(|j| self.set[*j].carried && self.set[*j].mined == Some(h))
                .collect();
            let ids: Vec<[u8; 32]> = of_block.iter().map(|j| sha256d(&raws[*j])).collect();
            for j in &of_block {
                bump_of_tx[*j] = Some(bumps.len() as u64);
            }
            shared += usize::from(ids.len() > 1);
            let (bump, root) = block(h, &ids, self.half_a_block);
            bumps.push(bump);
            roots.push((h, root));
        }
        if let Some((h, false)) = self.stranger {
            stranger(&mut bumps, &mut roots, h);
        }
        let entries: Vec<(Name, Option<u64>, &[u8])> = self
            .copies
            .iter()
            .map(|(k, name)| {
                let bump = match name {
                    Name::Named => bump_of_tx[*k],
                    Name::Wrong(i) => Some(*i),
                    _ => None,
                };
                (*name, bump, &raws[*k][..])
            })
            .collect();
        let body = beef(self.version, &bumps, &entries);
        let bytes = if self.atomic {
            let mut o = ATOMIC.to_le_bytes().to_vec();
            o.extend_from_slice(&sha256d(raws.last().expect("a subject")));
            o.extend_from_slice(&body);
            o
        } else {
            body
        };
        roots.sort_unstable();
        roots.dedup();
        Written {
            bytes,
            raws,
            roots,
            bump_of: bump_of_tx,
            shared,
        }
    }

    /// Transaction `k`'s proof's height, where the payment proves it: a
    /// BUMP the payment carries holds its id (the library's reader proves a
    /// transaction by any BUMP that carries it, whether or not a copy names
    /// it), and it is not 64 bytes long (the library sets such a proof
    /// aside).
    fn proven(&self, w: &Written, k: usize) -> Option<u32> {
        let t = &self.set[k];
        t.mined
            .filter(|_| w.bump_of[k].is_some() && w.raws[k].len() != 64)
    }

    /// The transaction the verifier judges: the Atomic prefix's, else the
    /// last written in full.
    fn judged(&self) -> Option<usize> {
        if self.atomic {
            return Some(self.set.len() - 1);
        }
        self.copies
            .iter()
            .rev()
            .find(|(_, n)| *n != Name::IdOnly)
            .map(|(k, _)| *k)
    }

    /// Each transaction written in full once, parents first, the subject
    /// last, Atomic, every proof named: the form an ordinary payment takes.
    fn plain(&self) -> bool {
        let mut seen = HashSet::new();
        self.atomic
            && self.copies.iter().all(|(k, n)| {
                let parents_in = self.set[*k].spends.iter().all(|(p, _)| seen.contains(p));
                let named_if_proven = match n {
                    Name::Named => true,
                    Name::Unnamed => !self.set[*k].carried || self.set[*k].mined.is_none(),
                    _ => false,
                };
                parents_in && named_if_proven && seen.insert(*k)
            })
            && self.copies.last().map(|(k, _)| *k) == Some(self.set.len() - 1)
    }
}

impl Written {
    /// The highest height of any proof the payment carries, whatever it
    /// proves: a 64-byte transaction and one not written among them. The
    /// check's own rule.
    fn highest(&self) -> Option<u32> {
        self.roots.iter().map(|(h, _)| *h).max()
    }
}

/// The heights coins are proven at: on both sides of each activation.
const HEIGHTS: [u32; 8] = [
    600_000,
    GENESIS - 1,
    GENESIS,
    GENESIS + 1,
    800_000,
    CHRONICLE - 1,
    CHRONICLE,
    955_000,
];

/// A small random set, as the wallet server's property draws one: one to
/// three proven roots; zero to four transactions over them in chains and
/// fans, some mined, each with one to three outputs and now and then a coin
/// from outside the payment as well; the subject over every transaction no
/// other spends, paying the server's script (one in eight: not). Each
/// output is spent once in the set (in one set of two, three locks in four
/// pass in every era and the rest after Chronicle alone). Locks: one that passes in every era,
/// one that fails in every era, one for the older era only, one for the
/// newer only, one for the newer only with work in it, one that asks its
/// unlocking script for a number and one for a signature; a transaction
/// of one input and one output now and then 64 bytes long; a root now and
/// then a coinbase. Heights keep the chain's order: none is below a mined
/// transaction it rests on, and now and then two or three are one block's.
fn draw_set(r: &mut Rng) -> Vec<T> {
    // One set in two is gentle: three locks in four pass in every era, the
    // rest after Chronicle alone, so the spend's era alone decides it.
    let gentle = r.below(2) == 0;
    let lock = move |r: &mut Rng| -> Vec<u8> {
        if gentle {
            return match r.below(8) {
                0 | 1 => NEWER_ONLY.to_vec(),
                2 => LEAVES_FIVE.to_vec(),
                3 => p2pk(),
                _ => ANY_ERA.to_vec(),
            };
        }
        match r.below(14) {
            0..=4 => ANY_ERA.to_vec(),
            5 => NO_ERA.to_vec(),
            6 | 7 => OLDER_ONLY.to_vec(),
            8 | 9 => NEWER_ONLY.to_vec(),
            10 => LEAVES_FIVE.to_vec(),
            11 => p2pk(),
            _ => newer_only_of(1 + r.below(3) as usize),
        }
    };
    // What unlocks `lock`: in a gentle set mostly what it asks for.
    let key = move |r: &mut Rng, lock: &[u8]| -> Key {
        let right = r.below(if gentle { 8 } else { 3 }) != 0;
        if lock == LEAVES_FIVE {
            return Key::Bytes(match (right, r.below(3)) {
                (true, _) => vec![0x55],
                (false, 0) => vec![0x54],
                // `OP_4 OP_1ADD`: leaves 5 and is not a push.
                (false, 1) => vec![0x54, 0x8b],
                (false, _) => Vec::new(),
            });
        }
        if lock == p2pk() {
            let (scope, wrong) = match (right, r.below(3)) {
                (true, 0) => (0x61, false),
                (true, _) => (0x41, false),
                (false, 0) => (0x01, false),
                (false, _) => (0x41, true),
            };
            return Key::Sign { scope, wrong };
        }
        // `OP_NOP`: leaves nothing and is not a push.
        Key::Bytes(if r.below(16) == 0 {
            vec![0x61]
        } else {
            Vec::new()
        })
    };
    let short = |r: &mut Rng| -> Vec<u8> {
        match r.below(4) {
            0 | 1 => ANY_ERA_4.to_vec(),
            2 => NO_ERA_4.to_vec(),
            _ => NEWER_ONLY.to_vec(),
        }
    };
    // A coin before Genesis one draw in eight.
    let height = |r: &mut Rng| match r.below(8) {
        0 => HEIGHTS[r.below(2) as usize],
        _ => HEIGHTS[2 + r.below(HEIGHTS.len() as u64 - 2) as usize],
    };
    // One block per proof: a height drawn again moves away from the
    // activation it sits by, so its era is kept.
    let mut used: HashSet<u32> = HashSet::new();
    let mut height = move |r: &mut Rng| {
        let mut h = height(r);
        let down = h < GENESIS || h == CHRONICLE - 1;
        while !used.insert(h) {
            h = if down { h - 1 } else { h + 1 };
        }
        h
    };
    let mut set = Vec::new();
    let mut unspent: Vec<(usize, u32)> = Vec::new();
    for k in 0..1 + r.below(3) as usize {
        let locks = if r.below(10) == 0 {
            vec![short(r)]
        } else {
            vec![lock(r), lock(r)]
        };
        unspent.extend((0..locks.len() as u32).map(|v| (k, v)));
        set.push(T {
            version: 1,
            spends: Vec::new(),
            keys: Vec::new(),
            locks,
            mined: Some(height(r)),
            carried: r.below(12) != 0,
            outside: false,
            coinbase: r.below(8) == 0,
            lock_time: 0,
            in_force: false,
        });
    }
    for _ in 0..r.below(5) {
        let k = set.len();
        let mut spends = Vec::new();
        for _ in 0..1 + r.below(2) {
            if unspent.is_empty() {
                break;
            }
            spends.push(unspent.remove(r.below(unspent.len() as u64) as usize));
        }
        let outside = r.below(10) == 0;
        let locks = if spends.len() == 1 && !outside && r.below(6) == 0 {
            vec![short(r)]
        } else {
            (0..1 + r.below(3)).map(|_| lock(r)).collect()
        };
        let keys = spends
            .iter()
            .map(|(p, v)| key(r, &set[*p].locks[*v as usize]))
            .collect();
        let mined = (r.below(3) == 0).then(|| height(r));
        unspent.extend((0..locks.len() as u32).map(|v| (k, v)));
        set.push(T {
            version: 1 + u32::from(r.below(3) == 0),
            spends,
            keys,
            locks,
            mined,
            carried: r.below(5) != 0,
            outside,
            coinbase: false,
            lock_time: 0,
            in_force: false,
        });
    }
    let spent: HashSet<usize> = set
        .iter()
        .flat_map(|t| t.spends.iter().map(|(p, _)| *p))
        .collect();
    let spends: Vec<(usize, u32)> = (0..set.len())
        .filter(|k| !spent.contains(k))
        .map(|k| (k, r.below(set[k].locks.len() as u64) as u32))
        .collect();
    let keys = spends
        .iter()
        .map(|(p, v)| key(r, &set[*p].locks[*v as usize]))
        .collect();
    let mined = (r.below(8) == 0).then(|| height(r));
    let locks = match r.below(8) {
        0 if spends.len() == 1 => vec![ANY_ERA_4.to_vec()],
        0 => vec![ANY_ERA.to_vec()],
        _ => vec![server_script()],
    };
    set.push(T {
        version: 1 + u32::from(r.below(2) == 0),
        spends,
        keys,
        locks,
        mined,
        carried: true,
        outside: false,
        coinbase: false,
        lock_time: 0,
        in_force: false,
    });
    // The chain's order: a transaction is mined above every mined
    // transaction it rests on (its proof's height drawn again where not).
    let mut taken: HashSet<u32> = set.iter().filter_map(|t| t.mined).collect();
    let mut above: Vec<u32> = Vec::new();
    for t in &mut set {
        let floor = t.spends.iter().map(|(p, _)| above[*p]).max().unwrap_or(0);
        if let Some(h) = t.mined.filter(|h| *h <= floor) {
            let mut n = floor.max(h) + 1;
            while !taken.insert(n) {
                n += 1;
            }
            t.mined = Some(n);
        }
        above.push(t.mined.unwrap_or(0).max(floor));
    }
    // One set in two: two or three carried transactions are of one block,
    // where the chain's order allows it. A block has one coinbase.
    let carried: Vec<usize> = (0..set.len())
        .filter(|k| set[*k].mined.is_some() && set[*k].carried)
        .collect();
    if carried.len() > 1 && r.below(2) == 0 {
        let block = set[carried[r.below(carried.len() as u64) as usize]].mined;
        for _ in 0..1 + r.below(2) {
            let k = carried[r.below(carried.len() as u64) as usize];
            let own = std::mem::replace(&mut set[k].mined, block);
            let of_block = set.iter().filter(|t| t.carried && t.mined == block);
            let coinbases = of_block.clone().filter(|t| t.coinbase).count();
            if !in_chains_order(&set) || coinbases > 1 || of_block.count() > 3 {
                set[k].mined = own;
            }
        }
    }
    set
}

/// No transaction is mined below one it rests on.
fn in_chains_order(set: &[T]) -> bool {
    let mut above: Vec<u32> = Vec::new();
    set.iter().all(|t| {
        let floor = t.spends.iter().map(|(p, _)| above[*p]).max().unwrap_or(0);
        above.push(t.mined.unwrap_or(0).max(floor));
        t.mined.is_none_or(|h| h >= floor)
    })
}

/// The tips a form is judged at: on both sides of each activation, now,
/// and none named.
const TIPS: [Option<u32>; 7] = [
    None,
    Some(GENESIS - 2),
    Some(GENESIS - 1),
    Some(CHRONICLE - 2),
    Some(CHRONICLE - 1),
    Some(CHRONICLE),
    Some(NOW),
];

/// A form drawn freely: BEEF V2 or, one in four, V1; three in four Atomic;
/// each transaction written one to three times, each copy naming its
/// carried proof or not, now and then naming a BUMP that does not carry
/// it; in V2 now and then a transaction's id alone, any transaction; the
/// copies in any order; in one of two forms with no prefix, a copy of the
/// subject moved to be the last written in full, and in one of two V2
/// forms with no prefix, the id alone of a proven transaction written
/// after every entry. The tip: now, a block or two behind the newest
/// proof (a header source that lags its own roots), or one of [`TIPS`];
/// where the set has a carried coinbase, one time in two about the height
/// it matures at. One form in six carries a proof of a transaction it does
/// not write, below or above every other. One subject in four that is not
/// mined has a lock time, about the spend's height or the tip's median time,
/// most of them in force.
fn draw_form(mut set: Vec<T>, r: &mut Rng, salt: u32) -> Form {
    let version = if r.below(4) == 0 { V1 } else { V2 };
    let atomic = r.below(4) != 0;
    let proofs: HashSet<u32> = set
        .iter()
        .filter(|t| t.carried)
        .filter_map(|t| t.mined)
        .collect();
    let stranger = (r.below(6) == 0).then(|| {
        let mut h = match (r.below(2), proofs.iter().max()) {
            (0, Some(newest)) => newest + 1,
            _ => HEIGHTS[2 + r.below(HEIGHTS.len() as u64 - 2) as usize],
        };
        while set.iter().any(|t| t.mined == Some(h)) {
            h += 1;
        }
        (h, r.below(2) == 0)
    });
    let n_bumps = proofs.len() as u64 + u64::from(stranger.is_some());
    let mut copies = Vec::new();
    for (k, t) in set.iter().enumerate() {
        let n = match r.below(20) {
            0..=9 => 1,
            10..=16 => 2,
            _ => 3,
        };
        let carried = t.mined.is_some() && t.carried;
        for copy in 0..n {
            // A carried root's first copy names its proof five times in
            // six, a carried transaction over the set's one time in two,
            // any later copy two in three.
            let named = match (copy, t.spends.is_empty()) {
                (0, true) => r.below(6) != 0,
                (0, false) => r.below(2) == 0,
                _ => r.below(3) != 0,
            };
            let name = if r.below(60) == 0 {
                Name::Wrong(r.below(n_bumps + 1))
            } else if carried && named {
                Name::Named
            } else {
                Name::Unnamed
            };
            copies.push((k, name));
        }
        if version == V2 && r.below(if carried { 6 } else { 24 }) == 0 {
            copies.push((k, Name::IdOnly));
        }
    }
    if r.below(4) == 0 {
        // Any order.
        for i in (1..copies.len()).rev() {
            copies.swap(i, r.below(i as u64 + 1) as usize);
        }
    } else {
        // Each transaction's first copy in the set's order; every other
        // copy, and each id alone, moved anywhere.
        let mut seen = HashSet::new();
        let (first, rest): (Vec<_>, Vec<_>) = copies
            .iter()
            .partition(|(k, n)| *n != Name::IdOnly && seen.insert(*k));
        copies = first;
        for c in rest {
            // Half anywhere; half after the transaction's first copy.
            let from = match r.below(2) {
                0 => 0,
                _ => copies
                    .iter()
                    .position(|(k, _)| *k == c.0)
                    .map_or(0, |p| p + 1),
            };
            let at = from + r.below((copies.len() - from) as u64 + 1) as usize;
            copies.insert(at, c);
        }
    }
    let subject = set.len() - 1;
    if !atomic && r.below(2) == 0 {
        let last_full = copies.iter().rposition(|(_, n)| *n != Name::IdOnly);
        let a_subject = copies
            .iter()
            .position(|(k, n)| *k == subject && *n != Name::IdOnly);
        if let (Some(last), Some(s)) = (last_full, a_subject) {
            copies.swap(last, s);
        }
    }
    // In V2 with no prefix, one form in two ends with the id alone of a
    // transaction the payment carries a proof of: three times in four, one
    // no unproven transaction spends, where there is one.
    let carried: Vec<usize> = (0..set.len())
        .filter(|k| set[*k].mined.is_some() && set[*k].carried)
        .collect();
    let unspent_by_unproven: Vec<usize> = carried
        .iter()
        .copied()
        .filter(|k| {
            set.iter()
                .all(|t| t.mined.is_some() || t.spends.iter().all(|(p, _)| p != k))
        })
        .collect();
    if version == V2 && !atomic && !carried.is_empty() && r.below(2) == 0 {
        let from = if !unspent_by_unproven.is_empty() && r.below(4) != 0 {
            &unspent_by_unproven
        } else {
            &carried
        };
        copies.push((from[r.below(from.len() as u64) as usize], Name::IdOnly));
    }
    // Now one time in three; one in six, a header source a block or two
    // behind the payment's newest proof; any other tip, or none, otherwise.
    let newest = set.iter().filter_map(|t| t.mined).max();
    let coinbase = set
        .iter()
        .find(|t| t.coinbase && t.carried)
        .and_then(|t| t.mined);
    let tip = match (r.below(6), newest, coinbase) {
        (3.., _, Some(h)) => Some(h + COINBASE_MATURITY - 3 + r.below(4) as u32),
        (0 | 1, _, _) => Some(NOW),
        (2, Some(h), _) => Some(h - 1 - r.below(2) as u32),
        _ => TIPS[r.below(TIPS.len() as u64) as usize],
    };
    if set[subject].mined.is_none() && r.below(4) == 0 {
        let highest = proofs.iter().copied().chain(stranger.map(|(h, _)| h)).max();
        let spend = coin_era::spend_height(tip, highest, &ChainParams::mainnet());
        set[subject].lock_time = match r.below(6) {
            0 | 1 => spend - 1,
            2 => spend,
            3 => spend + 1,
            4 => MTP - 1,
            _ => MTP,
        };
        set[subject].in_force = r.below(5) != 0;
    }
    let mut form = Form {
        set,
        salt,
        copies,
        version,
        atomic,
        tip,
        half_a_block: r.below(2) == 0,
        stranger,
    };
    // A wrong place that is the carrying BUMP's own is a true claim.
    let w = form.write();
    for (k, name) in &mut form.copies {
        if let Name::Wrong(i) = name {
            if w.bump_of[*k] == Some(*i) {
                *name = Name::Named;
            }
        }
    }
    form
}

/// The library's verifier's headers: the roots `roots` and the tip.
struct Tracker {
    roots: Vec<(u32, String)>,
    tip: Option<ChainTip>,
}

#[async_trait::async_trait]
impl ChainTracker for Tracker {
    async fn is_valid_root_for_height(
        &self,
        root: &str,
        height: u32,
    ) -> Result<bool, ChainTrackerError> {
        // One root per height, as a header holds one: the first the source
        // carries.
        Ok(self
            .roots
            .iter()
            .find(|(h, _)| *h == height)
            .is_some_and(|(_, r)| r.eq_ignore_ascii_case(root)))
    }
    async fn current_height(&self) -> Result<u32, ChainTrackerError> {
        Err(ChainTrackerError::Other(
            "height alone is not mining context".into(),
        ))
    }
    async fn mining_tip(&self) -> Result<Option<ChainTip>, ChainTrackerError> {
        Ok(self.tip)
    }
}

/// The library's stream verifier alone on `bytes`, under the standard word
/// of `chain`, the tip `tip`, the door's memory budget and no work bound.
async fn library_verdict(
    bytes: &[u8],
    roots: &[(u32, String)],
    tip: Option<u32>,
    chain: &ChainParams,
) -> Verdict {
    let mut reader = AsyncStreamVerifier::new(None).with_chain_params(chain.clone());
    reader.set_work_limit(None);
    reader.set_memory_limit(Some(default_stack_memory_limit(bytes.len())));
    reader
        .run(
            &mut SliceSource::new(bytes),
            &Tracker {
                roots: roots.to_vec(),
                tip: tip.map(|h| ChainTip::new(h, MTP)),
            },
        )
        .await
        .expect("a slice is read")
}

/// The creator of transaction `k`'s outputs, by the rule: proven at its
/// proof's height, or unproven with the floor its creators give.
fn creator(form: &Form, w: &Written, k: usize) -> Creator {
    if let Some(h) = form.proven(w, k) {
        return Creator::Proven(h);
    }
    let parents = inputs_of(&form.set[k])
        .into_iter()
        .map(|i| i.map(|(p, _)| creator(form, w, p)));
    Creator::Unproven {
        floor: coin_era::floor_of(parents),
    }
}

/// Whether `t` may be in a block at `spend`, over a tip of median time [`MTP`].
fn is_final(t: &T, spend: u32) -> bool {
    !t.in_force
        || t.lock_time
            < if t.lock_time < LOCK_TIME_IS_A_TIME {
                spend
            } else {
                MTP
            }
}

/// `judged` is final, no coinbase it rests on is immature, and
/// every unproven transaction `judged` rests on, each input read by the
/// library's one-input door under every era its coin's interval touches
/// (a proven coin: its proof's era), the spend at `spend`: `Ok` where every
/// reading passes, else what does not.
fn every_era_passes(
    form: &Form,
    w: &Written,
    judged: usize,
    chain: &ChainParams,
) -> Result<(), String> {
    let highest = w.highest();
    let spend = coin_era::spend_height(form.tip, highest, chain);
    let spend_word = form
        .tip
        .map(|t| t.max(highest.unwrap_or(0)).saturating_add(1));
    if form.proven(w, judged).is_none() && !is_final(&form.set[judged], spend) {
        return Err(format!("transaction {judged} is not final at {spend}"));
    }
    let mut seen = HashSet::new();
    let mut stack = vec![judged];
    while let Some(k) = stack.pop() {
        if !seen.insert(k) || form.proven(w, k).is_some() {
            continue;
        }
        for (vin, input) in inputs_of(&form.set[k]).into_iter().enumerate() {
            let Some((p, vout)) = input else {
                return Err(format!(
                    "transaction {k} spends a coin from outside the payment"
                ));
            };
            let mined = form.set[p].mined.filter(|_| form.set[p].coinbase);
            if mined.is_some_and(|h| spend < h + COINBASE_MATURITY) {
                return Err(format!(
                    "transaction {k} input {vin}: a coinbase not mature at {spend}"
                ));
            }
            let lock = &form.set[p].locks[vout as usize];
            let sats = values(&form.set)[p][vout as usize];
            let at: Vec<(Era, Option<u32>)> = match creator(form, w, p) {
                Creator::Proven(h) => vec![(Era::at(h, chain), Some(h))],
                c @ Creator::Unproven { .. } => {
                    coin_era::readings(coin_era::interval(c, spend), chain)
                        .into_iter()
                        .map(|e| (e, e.first_height(chain)))
                        .collect()
                }
            };
            for (era, coin) in at {
                let Some(coin) = coin.filter(|_| era != Era::BeforeGenesis) else {
                    return Err(format!(
                        "transaction {k} input {vin}: a coin before Genesis"
                    ));
                };
                let rules = chain
                    .word_for_input(Word::Standard, spend_word, Some(coin))
                    .map_err(|c| format!("transaction {k} input {vin} under {era:?}: {c:?}"))
                    .and_then(|word| InputRules::under(word).map_err(|e| e.to_string()))?
                    .with_memory_limit(default_stack_memory_limit(w.bytes.len()));
                if let Err(e) = verify_input(lock, sats, &w.raws[k], vin, &rules) {
                    return Err(format!("transaction {k} input {vin} under {era:?}: {e:?}"));
                }
            }
            stack.push(p);
        }
    }
    Ok(())
}

/// One form the line of judgment does not hold for.
#[derive(Clone, Debug)]
pub struct Difference {
    /// The form's number in the run.
    pub n: u64,
    /// Its bytes (hex).
    pub bytes: String,
    /// The tip its header source named.
    pub tip: Option<u32>,
    /// The door's answer.
    pub door: String,
    /// The verifier's alone.
    pub library: String,
    /// What does not hold, and the form in words.
    pub why: String,
}

/// The property's run through one door.
#[derive(Clone, Debug, Default)]
pub struct FormReport {
    /// How many forms were drawn.
    pub count: u64,
    /// The seed.
    pub seed: u64,
    /// The forms the line does not hold for, smallest first.
    pub differ: Vec<Difference>,
    /// The door's classes over every form.
    pub classes: BTreeMap<String, u64>,
    /// The verifier's verdicts alone over every form, by kind.
    pub library: BTreeMap<String, u64>,
    /// The forms the verifier alone takes and the door does not, by the
    /// door's class.
    pub strict: BTreeMap<String, u64>,
    /// Of those, the forms written as an ordinary payment is (each
    /// transaction once, parents first, the subject last, Atomic).
    pub strict_plain: BTreeMap<String, u64>,
    /// How many forms drew each dimension.
    pub dimensions: BTreeMap<&'static str, u64>,
    /// Of those, how many the door took.
    pub taken: BTreeMap<&'static str, u64>,
}

/// The verifier's verdict by kind: valid, the kind of a refusal of the
/// bytes, a refused spend's refusal, or not judged.
fn verdict_kind(v: &Verdict) -> String {
    match v {
        Verdict::Valid { .. } => "valid".into(),
        Verdict::Invalid { kind, .. } => format!("invalid: {kind:?}"),
        Verdict::SpendRefused { why, .. } => {
            format!("spend refused: {}", super::variant(&format!("{why:?}")))
        }
        Verdict::NotJudged { cause, .. } => {
            format!("not judged: {}", super::variant(&format!("{cause:?}")))
        }
        other => super::variant(&format!("{other:?}")),
    }
}

/// The class of an answer, without the transaction it names.
fn kind(c: &Class) -> String {
    c.to_string()
}

/// The property over `count` forms drawn from `seed`, through `door`: for
/// each form, the door's answer under a header source confirming the
/// form's roots and under one confirming none, beside the library's
/// verifier's alone. See the module's line of judgment.
pub async fn every_form<D, F>(count: u64, seed: u64, mut door: D) -> FormReport
where
    D: FnMut(Case) -> F,
    F: Future<Output = Class>,
{
    let chain = judging(ChainParams::mainnet());
    let mut r = Rng(seed);
    let mut report = FormReport {
        count,
        seed,
        ..FormReport::default()
    };
    let script = expected_script();
    for n in 0..count {
        let set = draw_set(&mut r);
        let form = draw_form(set, &mut r, n as u32);
        let w = form.write();
        let subject = form.set.len() - 1;
        let pays = form.set[subject].locks[0] == server_script();
        let ids = w
            .raws
            .iter()
            .map(|raw| display(sha256d(raw)))
            .collect::<Vec<_>>();
        let spend = coin_era::spend_height(form.tip, w.highest(), &chain);
        let timed = form.set[subject].in_force;
        let coinbase_spent = |mature: bool| {
            form.set.iter().any(|t| {
                t.mined.is_none()
                    && t.spends.iter().any(|(p, _)| {
                        let p = &form.set[*p];
                        p.coinbase
                            && p.mined
                                .is_some_and(|h| (spend >= h + COINBASE_MATURITY) == mature)
                    })
            })
        };
        let unlocks = |f: &dyn Fn(&Key) -> bool| form.set.iter().any(|t| t.keys.iter().any(f));
        let dimensions = [
            ("BEEF V1", form.version == V1),
            ("BEEF V2", form.version == V2),
            ("Atomic", form.atomic),
            (
                "an id alone",
                form.copies.iter().any(|(_, n)| *n == Name::IdOnly),
            ),
            (
                "an id alone after the last written in full",
                form.copies.last().is_some_and(|(_, n)| *n == Name::IdOnly),
            ),
            (
                "a transaction written more than once",
                (0..form.set.len()).any(|k| {
                    form.copies
                        .iter()
                        .filter(|(j, n)| *j == k && *n != Name::IdOnly)
                        .count()
                        > 1
                }),
            ),
            (
                "a proven copy and an unproven copy of one transaction",
                (0..form.set.len()).any(|k| {
                    form.copies.contains(&(k, Name::Named))
                        && form.copies.contains(&(k, Name::Unnamed))
                }),
            ),
            (
                "a proven child ahead of its parent",
                form.copies.iter().enumerate().any(|(at, (k, n))| {
                    *n == Name::Named
                        && form.set[*k]
                            .spends
                            .iter()
                            .any(|(p, _)| !form.copies[..at].iter().any(|(j, _)| j == p))
                }),
            ),
            (
                "a raw transaction above a proven one",
                form.set.iter().enumerate().any(|(k, t)| {
                    form.proven(&w, k).is_none()
                        && t.spends.iter().any(|(p, _)| {
                            form.proven(&w, *p).is_some() && !form.set[*p].spends.is_empty()
                        })
                }),
            ),
            (
                "a 64-byte transaction",
                w.raws.iter().any(|t| t.len() == 64),
            ),
            ("a subject that does not pay", !pays),
            (
                "a transaction of version 2",
                form.set.iter().any(|t| t.version == 2),
            ),
            (
                "a coin before Genesis",
                form.set
                    .iter()
                    .any(|t| t.mined.is_some_and(|h| h < GENESIS)),
            ),
            (
                "a coin between the activations",
                form.set
                    .iter()
                    .any(|t| t.mined.is_some_and(|h| (GENESIS..CHRONICLE).contains(&h))),
            ),
            (
                "a coin after Chronicle",
                form.set
                    .iter()
                    .any(|t| t.mined.is_some_and(|h| h >= CHRONICLE)),
            ),
            ("no tip", form.tip.is_none()),
            (
                "a tip before Genesis",
                form.tip.is_some_and(|t| t + 1 < GENESIS),
            ),
            (
                "a tip between the activations",
                form.tip
                    .is_some_and(|t| (GENESIS..CHRONICLE).contains(&(t + 1))),
            ),
            (
                "a tip after Chronicle",
                form.tip.is_some_and(|t| t + 1 >= CHRONICLE),
            ),
            ("a BUMP of several of its transactions", w.shared > 0),
            ("a proof of nothing written", form.stranger.is_some()),
            (
                "a lock time in force, final",
                timed && is_final(&form.set[subject], spend),
            ),
            (
                "a lock time in force, not final",
                timed && !is_final(&form.set[subject], spend),
            ),
            ("a mature coinbase spent", coinbase_spent(true)),
            ("an immature coinbase spent", coinbase_spent(false)),
            (
                "an unlocking script that pushes",
                unlocks(&|key| matches!(key, Key::Bytes(b) if b.len() == 1 && b != &[0x61])),
            ),
            (
                "an unlocking script that is not a push",
                unlocks(
                    &|key| matches!(key, Key::Bytes(b) if b.contains(&0x61) || b.contains(&0x8b)),
                ),
            ),
            (
                "a signature that verifies",
                unlocks(&|key| matches!(key, Key::Sign { wrong: false, .. })),
            ),
            (
                "a signature over another digest",
                unlocks(&|key| matches!(key, Key::Sign { wrong: true, .. })),
            ),
        ];
        for (dim, _) in dimensions.iter().filter(|(_, drawn)| *drawn) {
            *report.dimensions.entry(dim).or_default() += 1;
        }
        let case = Case {
            name: format!("form {n}"),
            bytes: w.bytes.clone(),
            output_index: 0,
            price: PRICE,
            expected_script: script.clone(),
            roots: w.roots.clone(),
            tip: form.tip,
            chain: chain.clone(),
        };
        let mut none = case.clone();
        none.roots = w.roots.iter().map(|(h, _)| (*h, "00".repeat(32))).collect();
        let got = door(case).await;
        let got_none = door(none).await;
        let verifier_tip = form.tip.map(|t| t.max(w.highest().unwrap_or(0)));
        let verdict = library_verdict(&w.bytes, &w.roots, verifier_tip, &chain).await;
        *report.classes.entry(kind(&got)).or_default() += 1;
        *report.library.entry(verdict_kind(&verdict)).or_default() += 1;
        let judged = form.judged();
        let mut wrong = Vec::new();
        if !form.atomic && got != Class::Other(NOT_ATOMIC.into()) {
            wrong.push(format!("a BEEF with no prefix is answered {got}"));
        }
        if let Class::Taken { txid } = &got {
            for (dim, _) in dimensions.iter().filter(|(_, drawn)| *drawn) {
                *report.taken.entry(dim).or_default() += 1;
            }
            if !verdict.is_valid() {
                wrong.push("taken where the verifier alone does not take".to_string());
            } else if judged.map(|k| &ids[k]) != Some(txid) {
                wrong.push(format!(
                    "taken naming {txid}; the verifier judged {:?}",
                    judged.map(|k| &ids[k])
                ));
            } else if let Err(why) = every_era_passes(&form, &w, judged.unwrap_or(subject), &chain)
            {
                wrong.push(format!("taken where a reading the rule owes fails: {why}"));
            }
        }
        // The check places every payment the verifier alone takes: it is
        // never its own `other` there.
        if verdict.is_valid()
            && pays
            && got
                == (Class::NotJudged {
                    cause: crate::node_word::OTHER.to_string(),
                })
        {
            wrong.push("not judged (other) where the verifier alone takes".into());
        }
        if matches!(got_none, Class::Taken { .. }) {
            wrong.push("taken with no root confirmed".into());
        }
        if form.atomic && verdict.is_valid() && pays && !matches!(got, Class::Taken { .. }) {
            *report.strict.entry(kind(&got)).or_default() += 1;
            if form.plain() {
                *report.strict_plain.entry(kind(&got)).or_default() += 1;
            }
        }
        if !wrong.is_empty() {
            report.differ.push(Difference {
                n,
                bytes: hex::encode(&w.bytes),
                tip: form.tip,
                door: format!("{got:?}"),
                library: format!("{verdict:?}"),
                why: format!(
                    "{}; set {:?}; copies {:?}; {}{}",
                    wrong.join("; "),
                    form.set
                        .iter()
                        .map(|t| (
                            t.spends.clone(),
                            t.mined,
                            t.carried,
                            t.outside,
                            t.locks.len(),
                            t.keys.clone(),
                            (t.coinbase, t.lock_time, t.in_force),
                        ))
                        .collect::<Vec<_>>(),
                    form.copies,
                    if form.atomic { "Atomic " } else { "" },
                    if form.version == V1 { "V1" } else { "V2" },
                ),
            });
        }
    }
    report.differ.sort_by_key(|d| d.bytes.len());
    report
}

/// Forms the property has drawn, judged again on every run: a payment
/// whose proof is carried and named only by a later copy of its
/// transaction, with a header source a block below that proof. The spend is
/// above every proof the payment carries; the transaction the check reads as
/// unproven leaves its coin's era unsettled, never taken.
const FOUND: &[(&str, &str, u32, &str)] = &[(
    "a spend above every proof the payment carries",
    concat!(
        "010101017e8ab71d72fa1deafdf525db0202917834d727c70b06bc9451d113727d36a947",
        "0100beef02fefa77090001010002c2eb45ea17aed665b014cb0592d5cf461c82aef98a39",
        "f543d6458cbb8f336bbcfec8660e000101000259bedc33e690b80e2b8530cb6072562e20",
        "41cf04a10fd9f28a1aba27b5952ee7050100000001fb39040000a0a0a0a0a0a0a0a0a0a0",
        "a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a00000000000ffffffff02881300000000000005",
        "006365685188130000000000000500636568510000000001000100000002c2eb45ea17ae",
        "d665b014cb0592d5cf461c82aef98a39f543d6458cbb8f336bbc0000000000ffffffffc2",
        "eb45ea17aed665b014cb0592d5cf461c82aef98a39f543d6458cbb8f336bbc0100000000",
        "ffffffff01102700000000000004528d548700000000000100000002c2eb45ea17aed665",
        "b014cb0592d5cf461c82aef98a39f543d6458cbb8f336bbc0000000000ffffffffc2eb45",
        "ea17aed665b014cb0592d5cf461c82aef98a39f543d6458cbb8f336bbc0100000000ffff",
        "ffff01102700000000000004528d5487000000000101020000000159bedc33e690b80e2b",
        "8530cb6072562e2041cf04a10fd9f28a1aba27b5952ee70000000000ffffffff03050d00",
        "0000000000050063656851050d00000000000004528d5487050d00000000000001510000",
        "0000000200000001c0638ef8f3ee0cc90b1fb0034f101beaea30e309769ec4461b6c8845",
        "6b7a98090000000000ffffffff01050d0000000000001976a914adf6b682d4883fbbcd3e",
        "9c28afe87a048cc03e2688ac0000000000",
    ),
    GENESIS - 1,
    "not judged (coinEraUnsettled)",
)];

/// The forms in [`FOUND`] through `door`, each answered as it names.
pub(crate) async fn found<D, F>(door: &mut D, report: &mut super::Report)
where
    D: FnMut(Case) -> F,
    F: Future<Output = Class>,
{
    for (name, bytes, tip, want) in FOUND {
        let bytes = hex::decode(bytes).expect("a found form's hex");
        let beef = bsv_sdk::transaction::Beef::from_binary(&bytes).expect("a found form's BEEF");
        let roots = beef
            .bumps()
            .iter()
            .map(|b| {
                let root = b.compute_root(None).expect("a found form's root");
                (b.block_height, root.to_string())
            })
            .collect();
        let case = Case {
            name: (*name).to_string(),
            bytes,
            output_index: 0,
            price: PRICE,
            expected_script: expected_script(),
            roots,
            tip: Some(*tip),
            chain: ChainParams::mainnet(),
        };
        let got = door(case).await;
        report.push("found", (*name).to_string(), got, (*want).to_string());
    }
}
