//! The node's word for a payment's scripts at the exported check, and the
//! settlement of an unproven coin's era.
//!
//! The check judges a payment's scripts once, under the node's standard
//! word of the spend's era: the library's stream verifier is given the
//! chain's parameters ([`HeaderService::chain_params`](crate::HeaderService::chain_params),
//! mainnet unless the host says otherwise) and the tip, and resolves the
//! word for each input itself: the transaction's flags from the spend's
//! height (the tip plus one; with no tip, the latest activation the
//! parameters know), the coin's from its creator's proven height. For a
//! creator the payment does not prove it reads the coin at the spend and at
//! the floor the creator's proven ancestry gives, never below Genesis, and
//! where the two differ judges nothing (`coinEraUnsettled`). A transaction the
//! payment proves is not run. The tip is never below a height the payment's
//! own checked proofs give, so the spend is above every proof.
//!
//! An unproven creator was not necessarily unmined: its coin's era is an
//! interval ([`crate::coin_era`]), from the floor its own proven ancestry
//! gives up to the spend. The check reads the bundle whole with the
//! library's in-memory reader, under the parse budget the output check reads a
//! payment under ([`crate::PAYMENT_PARSE_OVERHEAD_MULTIPLE`]; a bundle past
//! it is NOT JUDGED, `memoryBudget`): one copy of each transaction, the
//! first written, as the stream verifier keeps it, proven where the reader
//! says it is. Its subject is the library's: the transaction the Atomic
//! prefix names, the one the stream verifier judges; a
//! settlement whose subject is not the verifier's is NOT JUDGED (`other`).
//! Every proof's root is checked against the host's headers before the
//! verifier's pass, so no height of a proof reaches the tip's question, an
//! era, a floor or an answer unchecked. Then, for each input of
//! each unproven transaction the payment rests on, the check settles the
//! interval itself: each era it touches but the spend's, by
//! the library's one-input door under that era's word, with the door's
//! memory budget and work bounds. The host's work limit bounds each input's
//! reading and, as one figure (as at the wallet server), the transaction's
//! total: each input that passes is charged to its transaction's one total,
//! and a reading past either bound is NOT JUDGED (`workBudget`); with no
//! work limit named, the library's defaults hold (neither bound). The
//! readings stop at the first input that is not taken. All pass: taken; all
//! fail: refused; they differ, or the interval reaches before Genesis: NOT
//! JUDGED.
//!
//! A refusal is of a transaction not yet mined. Two are held back, each as
//! NOT JUDGED naming the transaction and no input: one of a transaction the
//! payment's own bytes show is mined, because a proof carries it or one that
//! rests on it (`other`); and one of an output that pays a script hash, where
//! the transaction's height can lie before Genesis (`beforeGenesis`): no
//! transaction its inputs reach, each line ended at the first a proof
//! carries, is proven at Genesis or later. Neither is ever a taking, and the
//! cure of both is that transaction with its own proof.
//!
//! NOT JUDGED here is no verdict on the payment: a host asks the wallet's
//! door (the storage server's `internalizeAction`, which judges the payment
//! whole), and does not refuse its buyer on it. The answers carry the
//! wallet server's words ([`NodeAnswer`]), so a caller reads one wire at
//! both.

use std::cell::Cell;
use std::collections::{BTreeSet, HashMap, HashSet};

use bsv_sdk::block::ChainParams;
use bsv_sdk::script::{NotJudgedCause, ScriptResource, Word};
use bsv_sdk::transaction::beef_stream::{BeefDecoder, Element, Hash32, SpendRefusal, Step};
use bsv_sdk::transaction::{
    Beef, BeefParseBudget, InputRefusal, InputRules, SpendingTransaction, Transaction, Txid,
    Verdict, WorkBudget,
};

use crate::coin_era::{self, Creator, Era};

/// `data.code` of a spend the node's word refuses: a script fails, or the
/// spend breaks the transaction's own rule.
pub const SPEND_REFUSED_CODE: &str = "ERR_SPEND_REFUSED";
/// `data.code` of a payment not final for the next block under the tip.
pub const NOT_FINAL_CODE: &str = "ERR_NOT_FINAL";
/// `data.code` of a spend of a coinbase output not matured for the next
/// block.
pub const IMMATURE_COINBASE_CODE: &str = "ERR_IMMATURE_COINBASE";
/// `data.code` of a spend this check did not judge; `data.cause` says why.
pub const NOT_JUDGED_CODE: &str = "ERR_NOT_JUDGED";

/// `data.cause`: a coin or a spend before Genesis, or a coin whose era's
/// interval reaches before Genesis.
pub const BEFORE_GENESIS: &str = "beforeGenesis";
/// `data.cause`: a run past the work budget.
pub const WORK_BUDGET: &str = "workBudget";
/// `data.cause`: a run past the memory budget.
pub const MEMORY_BUDGET: &str = "memoryBudget";
/// `data.cause`: a lock time or a coin's depth that only a tip settles,
/// with no tip.
pub const NEEDS_TIP: &str = "needsTip";
/// `data.cause`: anything else this check did not judge.
pub const OTHER: &str = "other";

/// What this check says of an input whose coin's era is not settled
/// ([`coin_era::COIN_ERA_UNSETTLED`]): the cure.
pub(crate) const ERA_UNSETTLED_TEXT: &str = "the coin's creator is not proven, and the eras its height can lie in read the coin differently: present the same payment again with the creator's proof, or once the creator is mined";
/// What this check says of a refused transaction the payment shows is mined
/// ([`OTHER`]): the cure.
pub(crate) const MINED_TEXT: &str = "the payment shows this transaction mined, by a proof of it or of one that rests on it, and a rule for a transaction not yet mined does not refuse it: present the same payment again with this transaction's own proof";
/// What this check says of a transaction not proven that pays a script hash
/// and whose height can lie before Genesis ([`BEFORE_GENESIS`]): the cure.
pub(crate) const SCRIPT_HASH_BEFORE_GENESIS_TEXT: &str = "this transaction pays a script hash, an output refused from Genesis on, and its height can lie before Genesis: present the same payment again with this transaction's own proof";
/// What this check says of an input whose parent the payment gives by its id
/// alone ([`OTHER`]): no output of the parent was read and no script was run.
pub(crate) const PARENT_BY_ID_ALONE_TEXT: &str = "the input's parent is given by its id alone: present the same payment again with that transaction's bytes, ahead of the transaction that spends it";

/// A refusal or a NOT JUDGED in the wallet server's words: the code, the
/// cause (NOT JUDGED alone), the transaction and the input it names, and
/// the lock time of a payment not final or the height of a coinbase not
/// matured.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct NodeAnswer {
    /// [`SPEND_REFUSED_CODE`], [`NOT_FINAL_CODE`],
    /// [`IMMATURE_COINBASE_CODE`] or [`NOT_JUDGED_CODE`].
    pub code: &'static str,
    /// The cause of a NOT JUDGED: [`BEFORE_GENESIS`],
    /// [`coin_era::COIN_ERA_UNSETTLED`], [`MEMORY_BUDGET`], [`WORK_BUDGET`],
    /// [`NEEDS_TIP`] or [`OTHER`]; `None` for a refusal.
    pub cause: Option<&'static str>,
    /// The transaction (display hex).
    pub txid: String,
    /// The input, where one is named (none for a payment not final: the
    /// lock time is the transaction's).
    pub input: Option<u32>,
    /// The transaction's lock time, for [`NOT_FINAL_CODE`] alone.
    pub lock_time: Option<u32>,
    /// The proven coinbase's height, for [`IMMATURE_COINBASE_CODE`] alone.
    pub coinbase_height: Option<u64>,
}

impl NodeAnswer {
    /// `true` for a NOT JUDGED: no verdict on the payment; ask the wallet's
    /// door.
    #[must_use]
    pub fn is_not_judged(&self) -> bool {
        self.code == NOT_JUDGED_CODE
    }

    /// The answer as the wallet server's `data` on the wire, member for
    /// member: `code`, `cause` (NOT JUDGED alone), `txid`, `input`, and
    /// `lockTime` (not final) or `coinbaseHeight` (a coinbase not matured).
    #[must_use]
    pub fn data(&self) -> serde_json::Value {
        let mut data = serde_json::json!({
            "code": self.code, "txid": self.txid, "input": self.input,
        });
        if let Some(cause) = self.cause {
            data["cause"] = cause.into();
        }
        if let Some(lock_time) = self.lock_time {
            data["lockTime"] = lock_time.into();
        }
        if let Some(height) = self.coinbase_height {
            data["coinbaseHeight"] = height.into();
        }
        data
    }
}

/// The wire's cause of the library's [`NotJudgedCause`]: the one mapping.
#[must_use]
pub fn cause_of(cause: &NotJudgedCause) -> &'static str {
    match cause {
        NotJudgedCause::CoinEraUnsettled { .. } => coin_era::COIN_ERA_UNSETTLED,
        NotJudgedCause::PreGenesisCoin { .. } | NotJudgedCause::PreGenesisSpend { .. } => {
            BEFORE_GENESIS
        }
        NotJudgedCause::WorkBudgetExceeded { .. }
        | NotJudgedCause::TransactionWorkBudgetExceeded { .. }
        | NotJudgedCause::StreamWorkBudgetExceeded { .. } => WORK_BUDGET,
        _ => OTHER,
    }
}

thread_local! {
    /// How many readings under an era other than the verifier's this thread
    /// has run: what a test reads to hold the readings to their bound.
    static OTHER_READINGS: Cell<u64> = const { Cell::new(0) };
}

thread_local! {
    /// The work the other readings this thread has run spent, in the work
    /// budget's units: what a test reads to hold a transaction's readings to
    /// its total.
    static OTHER_WORK: Cell<u64> = const { Cell::new(0) };
}

/// How many other readings this thread has run ([`settle`]).
#[cfg(test)]
pub(crate) fn other_readings_run() -> u64 {
    OTHER_READINGS.with(Cell::get)
}

/// The work the other readings this thread has run spent ([`settle`]).
#[cfg(test)]
pub(crate) fn other_work_spent() -> u64 {
    OTHER_WORK.with(Cell::get)
}

/// What the check settles on: the spend's height and era, and what the
/// verifier was told.
#[derive(Debug, Clone)]
pub(crate) struct Judgment {
    pub(crate) chain: ChainParams,
    /// The tip the verifier was given (already no lower than the highest
    /// checked proof), if any.
    pub(crate) tip: Option<u32>,
    /// The highest height the payment's proofs give.
    pub(crate) highest: Option<u32>,
    pub(crate) memory_limit: usize,
    /// The host's work limit: each input's reading, and each transaction's
    /// total of its other readings, one figure for both.
    pub(crate) work_limit: Option<u64>,
}

impl Judgment {
    /// The work budget of the other readings: the host's one figure for
    /// each input and for each transaction's total, as at the wallet server;
    /// with none named, the library's defaults (neither bound).
    fn work_budget(&self) -> WorkBudget {
        WorkBudget::new()
            .with_per_input(self.work_limit)
            .with_per_transaction(self.work_limit)
    }

    /// The spend's height ([`coin_era::spend_height`]).
    fn spend(&self) -> u32 {
        coin_era::spend_height(self.tip, self.highest, &self.chain)
    }

    /// The word of a reading under `era` (the coin at the era's first
    /// height), the spend at the height the verifier was given.
    fn rules(&self, era: Era) -> Result<InputRules, (&'static str, String)> {
        let Some(source) = era.first_height(&self.chain) else {
            return Err((BEFORE_GENESIS, "a coin before Genesis".into()));
        };
        let spend = match self.tip {
            Some(tip) => Some(
                tip.checked_add(1)
                    .ok_or((OTHER, "the tip has no next height".to_string()))?,
            ),
            None => None,
        };
        let word = self
            .chain
            .word_for_input(Word::Standard, spend, Some(source))
            .map_err(|c| (cause_of(&c), c.to_string()))?;
        let rules = InputRules::under(word)
            .map_err(|e| (OTHER, e.to_string()))?
            .with_memory_limit(self.memory_limit);
        Ok(match self.work_limit {
            Some(units) => rules.with_work_limit(units),
            None => rules,
        })
    }
}

/// One transaction the bundle holds in full, as the library's reader holds
/// it: its proof's height where the reader takes it as proven (a 64-byte
/// transaction's path it does not), its parse and its bytes.
pub(crate) struct Held {
    proven: Option<u32>,
    tx: Transaction,
    raw: Vec<u8>,
}

/// The bundle read whole by the library's reader: one entry per txid (the
/// first written in full, as the stream verifier keeps it), the subject
/// ([`subject_of`]), and each proof's height and root, lowest height first,
/// each distinct pair once (`None` where a proof's root does not compute);
/// and each transaction a proof carries, whether its entry names the proof,
/// another, or none, with the first such proof's height. One of 64 bytes is
/// carried by none: its path proves no transaction.
pub(crate) struct Bundle(
    HashMap<Txid, Held>,
    Option<Txid>,
    Option<Vec<(u32, String)>>,
    HashMap<Txid, u32>,
);

/// The payment's subject in a bundle the library's reader holds: the Atomic
/// prefix's transaction, else the last transaction written in full (a
/// txid-only entry is no transaction), the one the library's stream verifier
/// judges and `Beef::last_entry_spend` answers for. One rule, the library's,
/// for the tip's question, the output read from the bundle and the
/// settlement.
pub(crate) fn subject_of(beef: &Beef) -> Option<Txid> {
    beef.atomic_txid.or_else(|| {
        beef.txs()
            .iter()
            .rev()
            .find(|t| t.tx().is_some())
            .map(|t| t.txid())
    })
}

impl Bundle {
    /// The bundle `bytes` hold, by the library's own reader under the parse
    /// budget the output check reads a payment under
    /// ([`crate::PAYMENT_PARSE_OVERHEAD_MULTIPLE`], at most that multiple of
    /// the payment's bytes, which the door's figure bounds); else the cause
    /// of a NOT JUDGED: [`MEMORY_BUDGET`] past the budget, [`OTHER`] where
    /// the reader does not read them.
    pub(crate) fn read(bytes: &[u8]) -> Result<Self, &'static str> {
        Self::read_under(
            bytes,
            &BeefParseBudget::per_element_overhead_multiple(
                crate::brc29::PAYMENT_PARSE_OVERHEAD_MULTIPLE,
            ),
        )
    }

    fn read_under(bytes: &[u8], budget: &BeefParseBudget) -> Result<Self, &'static str> {
        let beef = match Beef::from_binary_with_parse_budget(bytes, budget) {
            Ok(beef) => beef,
            Err(
                bsv_sdk::Error::BeefResourceLimit(_) | bsv_sdk::Error::BeefElementResourceLimit(_),
            ) => return Err(MEMORY_BUDGET),
            Err(_) => return Err(OTHER),
        };
        let mut held = HashMap::new();
        for entry in beef.txs() {
            if held.contains_key(&entry.txid()) {
                continue;
            }
            let Some(raw) = entry.raw_tx_or_compute() else {
                continue;
            };
            let Ok(tx) = Transaction::from_binary(&raw) else {
                continue;
            };
            let proven = entry
                .bump_index()
                .and_then(|i| beef.bumps().get(i))
                .map(|b| b.block_height);
            held.insert(entry.txid(), Held { proven, tx, raw });
        }
        let mut carried = HashMap::new();
        for bump in beef.bumps() {
            for txid in bump
                .path
                .iter()
                .take(1)
                .flatten()
                .filter_map(|leaf| leaf.txid())
            {
                if held.get(&txid).is_none_or(|h| h.raw.len() != 64) {
                    carried.entry(txid).or_insert(bump.block_height);
                }
            }
        }
        let roots: Option<Vec<(u32, String)>> = beef
            .bumps()
            .iter()
            .map(|b| {
                b.compute_root(None)
                    .ok()
                    .map(|root| (b.block_height, root.to_string()))
            })
            .collect();
        let roots = roots.map(|mut roots| {
            roots.sort_unstable();
            roots.dedup();
            roots
        });
        Ok(Self(held, subject_of(&beef), roots, carried))
    }

    /// Every transaction met from `starts` through their inputs, `starts`
    /// among them; a line goes no further than a transaction `ends` holds of
    /// or one not held in full.
    fn reached(
        &self,
        starts: impl IntoIterator<Item = Txid>,
        ends: impl Fn(&Txid) -> bool,
    ) -> HashSet<Txid> {
        let mut met: HashSet<Txid> = HashSet::new();
        let mut open: Vec<Txid> = starts.into_iter().collect();
        while let Some(txid) = open.pop() {
            if !met.insert(txid) || ends(&txid) {
                continue;
            }
            if let Some(held) = self.0.get(&txid) {
                open.extend(held.tx.inputs().iter().filter_map(|i| i.source_txid));
            }
        }
        met
    }

    /// Whether the payment shows `txid` mined: a proof carries it, or one
    /// held in full that rests on it.
    fn is_mined(&self, txid: &Txid) -> bool {
        let proven = self.3.keys().copied().filter(|t| self.0.contains_key(t));
        self.reached(proven, |_| false).contains(txid)
    }

    /// Whether `txid`, carried by no proof, can be of a block below `height`:
    /// no transaction it rests on, each line ended at the first a proof
    /// carries, is of a block at or above it.
    fn can_be_below(&self, height: u32, txid: &Txid) -> bool {
        self.reached([*txid], |t| t != txid && self.3.contains_key(t))
            .iter()
            .filter(|t| *t != txid)
            .filter_map(|t| self.3.get(t))
            .all(|proven| *proven < height)
    }

    /// Why a refusal of `txid` (wire order) is no refusal of the payment: the
    /// cause and its text. `None`: the refusal stands. `script_hash`: it is
    /// of an output that pays a script hash, refused from `genesis` on.
    pub(crate) fn holds_back(
        &self,
        txid: [u8; 32],
        script_hash: bool,
        genesis: u32,
    ) -> Option<(&'static str, &'static str)> {
        let txid = Txid::from_wire_bytes(txid);
        if self.is_mined(&txid) {
            Some((OTHER, MINED_TEXT))
        } else if script_hash && self.can_be_below(genesis, &txid) {
            Some((BEFORE_GENESIS, SCRIPT_HASH_BEFORE_GENESIS_TEXT))
        } else {
            None
        }
    }

    /// The verifier's answer, but where it met a coin proven before `genesis`
    /// by the time it stopped: then that spend, NOT JUDGED
    /// ([`NotJudgedCause::PreGenesisCoin`]), whatever the scripts gave. The
    /// verifier judges such a coin; this check does not. `bytes` are the
    /// bundle's own.
    pub(crate) fn hold_before_genesis(
        &self,
        bytes: &[u8],
        genesis: u32,
        verdict: Verdict,
    ) -> Verdict {
        // Where it stopped: the transaction, and how many of its inputs'
        // coins it had met.
        let stop = match &verdict {
            Verdict::Valid { .. } => None,
            Verdict::SpendRefused {
                txid, input, why, ..
            } => Some((
                *txid,
                match (why, input) {
                    (SpendRefusal::CreatesValue, _) => usize::MAX,
                    (
                        SpendRefusal::Script(_)
                        | SpendRefusal::Resource(_)
                        | SpendRefusal::NotJudged { .. },
                        Some(input),
                    ) => *input as usize + 1,
                    _ => 0,
                },
            )),
            Verdict::NotJudged {
                cause: NotJudgedCause::Confiscation,
                txid,
                ..
            }
            | Verdict::Unverifiable { txid, .. } => Some((*txid, 0)),
            Verdict::NotJudged { txid, input, .. } => Some((*txid, *input as usize + 1)),
            _ => return verdict,
        };
        self.spend_before_genesis(bytes, genesis, stop)
            .unwrap_or(verdict)
    }

    /// The first spend of a coin proven before `genesis`, up to `stop`, in the
    /// order the verifier judges the transactions: as they are written, but
    /// one written ahead of a creator, proven or not, once the last of its
    /// creators is read, the earliest written first.
    fn spend_before_genesis(
        &self,
        mut bytes: &[u8],
        genesis: u32,
        stop: Option<(Hash32, usize)>,
    ) -> Option<Verdict> {
        let before = |txid: &Hash32| {
            self.0
                .get(&Txid::from_wire_bytes(*txid))
                .and_then(|held| held.proven)
                .filter(|height| *height < genesis)
        };
        if !self
            .0
            .values()
            .any(|h| h.proven.is_some_and(|p| p < genesis))
        {
            return None;
        }
        /// An unproven transaction not judged yet: its inputs, each by where
        /// it is written and the transaction it spends, and how many of those
        /// are not read.
        struct Unjudged {
            txid: Hash32,
            spends: Vec<(u64, Hash32)>,
            missing: usize,
        }
        // The transactions read (`done`); those not judged, by where each is
        // written; who waits on each; and those that wait on none.
        let mut done: HashSet<Hash32> = HashSet::new();
        let mut held: HashMap<u64, Unjudged> = HashMap::new();
        let mut waiting: HashMap<Hash32, Vec<u64>> = HashMap::new();
        let mut ready: BTreeSet<u64> = BTreeSet::new();
        let mut decoder = BeefDecoder::new();
        while let Ok(Step::Element(element)) = decoder.next(&mut bytes) {
            let mut read = match element {
                Element::Bump(_) => continue,
                Element::TxidOnly { txid, .. } => Some(txid),
                Element::Tx {
                    offset,
                    txid,
                    bump_index,
                    body,
                } => {
                    // A 64-byte transaction's path proves it not.
                    let proven = bump_index.is_some() && body.raw.len() != 64;
                    if proven || done.contains(&txid) {
                        Some(txid)
                    } else {
                        let spends: Vec<_> = body.inputs.iter().map(|i| (i.at, i.prev)).collect();
                        let mut missing = 0;
                        for (_, prev) in spends.iter().filter(|(_, prev)| !done.contains(prev)) {
                            waiting.entry(*prev).or_default().push(offset);
                            missing += 1;
                        }
                        held.insert(
                            offset,
                            Unjudged {
                                txid,
                                spends,
                                missing,
                            },
                        );
                        if missing == 0 {
                            ready.insert(offset);
                        }
                        None
                    }
                }
            };
            loop {
                if let Some(txid) = read.take().filter(|txid| done.insert(*txid)) {
                    for at in waiting.remove(&txid).unwrap_or_default() {
                        if let Some(tx) = held.get_mut(&at) {
                            tx.missing -= 1;
                            if tx.missing == 0 {
                                ready.insert(at);
                            }
                        }
                    }
                }
                let Some(Unjudged { txid, spends, .. }) =
                    ready.pop_first().and_then(|at| held.remove(&at))
                else {
                    break;
                };
                if done.contains(&txid) {
                    continue;
                }
                let stopped = stop.filter(|(stopped, _)| *stopped == txid);
                let met = stopped.map_or(usize::MAX, |(_, met)| met);
                for (vin, (at, prev)) in spends.iter().enumerate().take(met) {
                    if let Some(height) = before(prev) {
                        return Some(Verdict::NotJudged {
                            offset: *at,
                            txid,
                            input: vin as u32,
                            cause: NotJudgedCause::PreGenesisCoin {
                                height,
                                genesis_height: genesis,
                            },
                        });
                    }
                }
                if stopped.is_some() {
                    return None;
                }
                read = Some(txid);
            }
        }
        None
    }

    /// Each proof's height and root, lowest height first, to hold to the
    /// host's headers before any of the heights is used; `None` where a
    /// proof's root does not compute.
    pub(crate) fn roots(&self) -> Option<&[(u32, String)]> {
        self.2.as_deref()
    }

    /// The subject's output `index`: its amount, its script, and how many
    /// outputs the subject has.
    pub(crate) fn subject_output(&self, index: usize) -> Option<(u64, Vec<u8>, usize)> {
        let tx = &self.0.get(&self.1?)?.tx;
        let out = tx.outputs().get(index)?;
        Some((
            out.satoshis.unwrap_or(0),
            out.locking_script.to_binary(),
            tx.outputs().len(),
        ))
    }

    /// The highest height the bundle's proofs give: every proof it carries,
    /// each root held to the host's headers before a height is used.
    pub(crate) fn highest(&self) -> Option<u32> {
        let held = self.0.values().filter_map(|h| h.proven).max();
        let carried = self.2.as_ref().and_then(|roots| roots.last()).map(|r| r.0);
        held.max(carried)
    }

    /// Whether it holds a transaction it does not prove.
    pub(crate) fn has_unproven(&self) -> bool {
        self.0.values().any(|h| h.proven.is_none())
    }

    /// Whether only a tip settles something here: an unproven transaction
    /// with a lock time in force, or a proven transaction whose coins mature
    /// by depth (a coinbase, a confiscation transaction) beside an unproven
    /// one.
    pub(crate) fn needs_tip(&self) -> bool {
        let matures = self.0.values().any(|h| {
            h.proven.is_some()
                && (is_confiscation(&h.tx)
                    || h.tx.inputs().len() == 1
                        && h.tx.inputs()[0].source_output_index == u32::MAX
                        && h.tx.inputs()[0].source_txid.is_none_or(|t| t.is_null()))
        });
        let timed = self.0.values().any(|h| {
            h.proven.is_none()
                && h.tx.lock_time() != 0
                && h.tx.inputs().iter().any(|i| i.sequence != u32::MAX)
        });
        timed || (matures && self.has_unproven())
    }

    /// Every transaction's creator: proven at its proof's height, or
    /// unproven with the floor its held creators give
    /// ([`coin_era::floor_of`]), recursively.
    fn creators(&self) -> HashMap<Txid, Creator> {
        let mut done: HashMap<Txid, Creator> = HashMap::new();
        let mut open: HashSet<Txid> = HashSet::new();
        for start in self.0.keys() {
            // Creators first, without recursion: a long chain is a long
            // list, not a deep stack.
            let mut stack = vec![(*start, false)];
            while let Some((txid, expanded)) = stack.pop() {
                if done.contains_key(&txid) {
                    continue;
                }
                let Some(held) = self.0.get(&txid) else {
                    continue;
                };
                if let Some(h) = held.proven {
                    done.insert(txid, Creator::Proven(h));
                    continue;
                }
                let parents = held.tx.inputs().iter().filter_map(|i| i.source_txid);
                if expanded {
                    open.remove(&txid);
                    let floor = coin_era::floor_of(parents.map(|p| done.get(&p).copied()));
                    done.insert(txid, Creator::Unproven { floor });
                } else if open.insert(txid) {
                    stack.push((txid, true));
                    for p in parents {
                        if !done.contains_key(&p) && !open.contains(&p) {
                            stack.push((p, false));
                        }
                    }
                }
            }
        }
        done
    }
}

/// Whether `tx` is a confiscation transaction: its first output's script
/// begins `OP_FALSE OP_RETURN "cftx"`, the reader's own rule.
fn is_confiscation(tx: &Transaction) -> bool {
    tx.outputs().first().is_some_and(|output| {
        output
            .locking_script
            .to_binary()
            .starts_with(&[0x00, 0x6a, 0x04, b'c', b'f', b't', b'x'])
    })
}

/// The rule's answer on one input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Settled {
    Taken,
    /// Refused under every era read.
    Refused,
    NotJudged {
        cause: &'static str,
        detail: String,
    },
}

/// Input `vin` of `held`, an unproven transaction, judged by the rule:
/// `ran` is the verifier's answer on the reading it ran (the coin's proven
/// era, or the spend's for an unproven creator), and every other era the
/// coin's interval touches is read here. Each reading that passes is
/// charged to `total`, the transaction's one total.
fn settle_input(
    j: &Judgment,
    bundle: &Bundle,
    creators: &HashMap<Txid, Creator>,
    (held, prepared): (&Held, &SpendingTransaction),
    vin: usize,
    ran: bool,
    total: &mut u64,
) -> Settled {
    let not_judged = |cause: &'static str, detail: String| Settled::NotJudged { cause, detail };
    let Some(input) = held.tx.inputs().get(vin) else {
        return not_judged(OTHER, format!("no input {vin}"));
    };
    let Some(prev) = input.source_txid else {
        return not_judged(OTHER, "the input names no transaction".into());
    };
    let (Some(creator), Some(output)) = (
        creators.get(&prev),
        bundle
            .0
            .get(&prev)
            .and_then(|c| c.tx.outputs().get(input.source_output_index as usize)),
    ) else {
        return not_judged(OTHER, "the coin's output is not in the payment".into());
    };
    let spend = j.spend();
    let eras = coin_era::readings(coin_era::interval(*creator, spend), &j.chain);
    if eras.contains(&Era::BeforeGenesis) {
        return not_judged(
            BEFORE_GENESIS,
            "the coin's era can lie before Genesis".into(),
        );
    }
    let ran_era = match creator {
        Creator::Proven(h) => Era::at(*h, &j.chain),
        Creator::Unproven { .. } => Era::at(spend, &j.chain),
    };
    let lock = output.locking_script.to_binary();
    let sats = output.satoshis.unwrap_or(0);
    let budget = j.work_budget();
    let mut passed: Vec<Era> = Vec::new();
    if ran {
        passed.push(ran_era);
    }
    for era in eras.iter().copied().filter(|e| *e != ran_era) {
        let rules = match j.rules(era) {
            Ok(rules) => rules,
            Err((cause, detail)) => return not_judged(cause, detail),
        };
        OTHER_READINGS.with(|n| n.set(n.get() + 1));
        match prepared.verify_input(vin, &lock, sats, &rules) {
            Ok(done) => {
                OTHER_WORK.with(|n| n.set(n.get().saturating_add(done.work_spent)));
                if let Err(cause) = budget.charge(total, vin as u32, done.work_spent) {
                    return not_judged(cause_of(&cause), cause.to_string());
                }
                passed.push(era);
            }
            Err(InputRefusal::Invalid(_)) => {}
            Err(InputRefusal::Declined(e)) => {
                let cause = match e.resource_limit.map(|l| l.resource) {
                    Some(ScriptResource::Work) => WORK_BUDGET,
                    Some(_) => MEMORY_BUDGET,
                    None => OTHER,
                };
                return not_judged(cause, e.message.clone());
            }
            Err(e) => return not_judged(OTHER, e.to_string()),
        }
    }
    match coin_era::verdict(&eras, |e| passed.contains(&e)) {
        coin_era::Verdict::Taken => Settled::Taken,
        coin_era::Verdict::Refused => Settled::Refused,
        coin_era::Verdict::NotJudged(cause) => not_judged(cause, ERA_UNSETTLED_TEXT.into()),
    }
}

/// Where the settlement stops: the answer, the transaction (display hex)
/// and the input.
#[derive(Debug)]
pub(crate) struct Stop {
    pub(crate) txid: String,
    pub(crate) input: u32,
    pub(crate) settled: Settled,
}

impl Stop {
    /// NOT JUDGED with `cause` at the subject `txid` (display hex), input 0:
    /// a settlement that cannot place the payment.
    pub(crate) fn not_judged(txid: &str, cause: &'static str, detail: &str) -> Self {
        Self {
            txid: txid.to_string(),
            input: 0,
            settled: Settled::NotJudged {
                cause,
                detail: detail.to_string(),
            },
        }
    }
}

fn display(txid: &Txid) -> String {
    hex::encode(txid.to_display_bytes())
}

/// The payment the verifier took, settled by the rule: every input of every
/// unproven transaction the subject rests on, creators first, each
/// transaction's inputs in order. `None`: every input is taken. A payment
/// the reader does not hold whole, or whose subject or ancestry it does not
/// place, is NOT JUDGED (`other`): silence is not a taking.
pub(crate) fn settle(j: &Judgment, bundle: Option<&Bundle>, subject: &str) -> Option<Stop> {
    let other = |detail: &str| Stop {
        txid: subject.to_string(),
        input: 0,
        settled: Settled::NotJudged {
            cause: OTHER,
            detail: detail.to_string(),
        },
    };
    let Some(bundle) = bundle else {
        return Some(other("the payment's bundle is not read whole"));
    };
    let Some(subject_id) = Txid::from_hex(subject)
        .ok()
        .filter(|t| bundle.0.contains_key(t))
    else {
        return Some(other("the payment's bundle does not hold the subject"));
    };
    if bundle.1 != Some(subject_id) {
        return Some(other(
            "the bundle's subject is not the transaction the verifier judged",
        ));
    }
    let creators = bundle.creators();
    // The unproven transactions the subject rests on, creators first.
    let mut order: Vec<Txid> = Vec::new();
    let mut seen: HashSet<Txid> = HashSet::new();
    let mut stack = vec![(subject_id, false)];
    while let Some((txid, expanded)) = stack.pop() {
        if expanded {
            order.push(txid);
            continue;
        }
        if !seen.insert(txid) {
            continue;
        }
        match (creators.get(&txid), bundle.0.get(&txid)) {
            (Some(Creator::Proven(_)), _) => {}
            (Some(Creator::Unproven { .. }), Some(held)) => {
                stack.push((txid, true));
                for i in held.tx.inputs() {
                    match i.source_txid {
                        Some(p) => stack.push((p, false)),
                        None => return Some(other("an input names no transaction")),
                    }
                }
            }
            _ => return Some(other("a transaction the payment rests on is not held")),
        }
    }
    for txid in order {
        let Some(held) = bundle.0.get(&txid) else {
            return Some(other("a transaction the payment rests on is not held"));
        };
        let Ok(prepared) = SpendingTransaction::from_bytes(&held.raw) else {
            return Some(other("a transaction the payment rests on does not read"));
        };
        let mut total = 0;
        for vin in 0..held.tx.inputs().len() {
            let settled = settle_input(
                j,
                bundle,
                &creators,
                (held, &prepared),
                vin,
                true,
                &mut total,
            );
            if settled != Settled::Taken {
                return Some(Stop {
                    txid: display(&txid),
                    input: vin as u32,
                    settled,
                });
            }
        }
    }
    None
}

/// The rule's answer on input `input` of `txid` (wire order), which the
/// verifier refused under the reading it ran: `None` where the bundle does
/// not hold the transaction unproven (the verifier's refusal stands).
pub(crate) fn settle_refused(
    j: &Judgment,
    bundle: Option<&Bundle>,
    txid: [u8; 32],
    input: u32,
) -> Option<Settled> {
    let bundle = bundle?;
    let txid = Txid::from_wire_bytes(txid);
    let held = bundle.0.get(&txid).filter(|h| h.proven.is_none())?;
    let prepared = SpendingTransaction::from_bytes(&held.raw).ok()?;
    let creators = bundle.creators();
    let mut total = 0;
    Some(settle_input(
        j,
        bundle,
        &creators,
        (held, &prepared),
        input as usize,
        false,
        &mut total,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bsv_sdk::primitives::{sha256d, to_var_int};

    const ANY_ERA: &[u8] = &[0x51];
    /// Runs only for a coin after Chronicle.
    const NEWER_ONLY: &[u8] = &[0x52, 0x8d, 0x54, 0x87];

    fn raw(inputs: &[([u8; 32], u32)], locks: &[&[u8]]) -> Vec<u8> {
        let mut v = 1u32.to_le_bytes().to_vec();
        v.extend(to_var_int(inputs.len() as u64));
        for (prev, vout) in inputs {
            v.extend_from_slice(prev);
            v.extend_from_slice(&vout.to_le_bytes());
            v.push(0);
            v.extend_from_slice(&u32::MAX.to_le_bytes());
        }
        v.extend(to_var_int(locks.len() as u64));
        for lock in locks {
            v.extend_from_slice(&10_000u64.to_le_bytes());
            v.extend(to_var_int(lock.len() as u64));
            v.extend_from_slice(lock);
        }
        v.extend_from_slice(&0u32.to_le_bytes());
        v
    }

    /// A parent proven at 900,000; an unproven creator spending it, its
    /// outputs locked by `locks`; a subject spending each of them in order.
    fn payment(locks: &[&[u8]]) -> (Vec<u8>, String) {
        let parent = raw(&[([0xA0; 32], 0)], &[ANY_ERA, ANY_ERA]);
        let parent_id = sha256d(&parent);
        let creator = raw(&[(parent_id, 0)], locks);
        let creator_id = sha256d(&creator);
        let inputs: Vec<([u8; 32], u32)> =
            (0..locks.len() as u32).map(|k| (creator_id, k)).collect();
        let subject = raw(&inputs, &[ANY_ERA, ANY_ERA]);
        let mut v = 0xEFBE_0002u32.to_le_bytes().to_vec();
        v.push(1);
        v.extend(to_var_int(900_000));
        v.extend_from_slice(&[1, 1, 0, 2]);
        v.extend_from_slice(&parent_id);
        v.push(3);
        v.extend_from_slice(&[1, 0]);
        v.extend_from_slice(&parent);
        v.push(0);
        v.extend_from_slice(&creator);
        v.push(0);
        v.extend_from_slice(&subject);
        let mut shown = sha256d(&subject);
        shown.reverse();
        (v, hex::encode(shown))
    }

    /// Property (v): a transaction's other readings stop at its first input
    /// that is not taken; with every input taken, one other reading each.
    #[test]
    fn a_transactions_readings_stop_at_its_first_input_not_taken() {
        let judgment = Judgment {
            chain: ChainParams::mainnet(),
            tip: Some(967_896),
            highest: Some(900_000),
            memory_limit: 1_000_000,
            work_limit: None,
        };
        const N: usize = 5;
        for stop in 0..=N {
            let locks: Vec<&[u8]> = (0..N)
                .map(|k| if k == stop { NEWER_ONLY } else { ANY_ERA })
                .collect();
            let (bytes, subject) = payment(&locks);
            let bundle = Bundle::read(&bytes).expect("the reader reads it");
            let before = other_readings_run();
            let settled = settle(&judgment, Some(&bundle), &subject);
            let run = other_readings_run() - before;
            if stop < N {
                let stop_at = settled.expect("not taken");
                assert_eq!(stop_at.txid, subject);
                assert_eq!(stop_at.input, stop as u32);
                assert!(matches!(
                    stop_at.settled,
                    Settled::NotJudged { cause, .. } if cause == coin_era::COIN_ERA_UNSETTLED
                ));
                assert_eq!(run, stop as u64 + 1, "stop at {stop}");
            } else {
                assert!(settled.is_none());
                assert_eq!(run, N as u64);
            }
        }
    }

    /// A bundle the reader does not hold, or one whose subject it does not
    /// hold, is not judged: silence is not a taking.
    #[test]
    fn silence_is_not_a_taking() {
        let judgment = Judgment {
            chain: ChainParams::mainnet(),
            tip: None,
            highest: None,
            memory_limit: 1_000_000,
            work_limit: None,
        };
        let stop = settle(&judgment, None, &"00".repeat(32)).expect("not taken");
        assert!(matches!(stop.settled, Settled::NotJudged { cause, .. } if cause == OTHER));
        let (bytes, _) = payment(&[ANY_ERA]);
        let bundle = Bundle::read(&bytes).unwrap();
        let stop = settle(&judgment, Some(&bundle), &"11".repeat(32)).expect("not taken");
        assert!(matches!(stop.settled, Settled::NotJudged { cause, .. } if cause == OTHER));
    }

    /// Runs in every era, with some work: `OP_1 OP_DROP` five times, `OP_1`.
    const SOME_WORK: &[u8] = &[
        0x51, 0x75, 0x51, 0x75, 0x51, 0x75, 0x51, 0x75, 0x51, 0x75, 0x51,
    ];

    /// The work one other reading of `SOME_WORK` spends, by the library's
    /// one-input door under the era before Chronicle.
    fn one_readings_work(judgment: &Judgment, bundle: &Bundle, subject: &str) -> u64 {
        let id = Txid::from_hex(subject).unwrap();
        let held = bundle.0.get(&id).unwrap();
        let prepared = SpendingTransaction::from_bytes(&held.raw).unwrap();
        let rules = judgment.rules(Era::AfterGenesis).unwrap();
        prepared
            .verify_input(0, SOME_WORK, 10_000, &rules)
            .unwrap()
            .work_spent
    }

    /// A transaction's other readings are held to its one work total: each
    /// input's reading inside the per-input bound, three together past the
    /// transaction's, and the input whose reading crosses it is not judged
    /// (`workBudget`), naming that input.
    #[test]
    fn a_transactions_other_readings_stop_at_its_work_total() {
        let unbounded = Judgment {
            chain: ChainParams::mainnet(),
            tip: Some(967_896),
            highest: Some(900_000),
            memory_limit: 1_000_000,
            work_limit: None,
        };
        let (bytes, subject) = payment(&[SOME_WORK, SOME_WORK, SOME_WORK]);
        let bundle = Bundle::read(&bytes).expect("the reader reads it");
        assert!(settle(&unbounded, Some(&bundle), &subject).is_none());
        let w = one_readings_work(&unbounded, &bundle, &subject);
        assert!(w > 1, "{w}");
        // Each reading within the bound; two together past it.
        let limit = w + w / 2;
        let bounded = Judgment {
            work_limit: Some(limit),
            ..unbounded
        };
        let stop = settle(&bounded, Some(&bundle), &subject).expect("not taken");
        assert_eq!(stop.txid, subject);
        assert_eq!(stop.input, 1);
        assert!(
            matches!(stop.settled, Settled::NotJudged { cause, .. } if cause == WORK_BUDGET),
            "{stop:?}"
        );
    }

    /// A transaction's other readings spend at most its work total in the
    /// inputs that pass and one input's bound in the input that ends them.
    #[test]
    fn a_transactions_other_readings_spend_at_most_its_total_and_one_input() {
        let judgment = Judgment {
            chain: ChainParams::mainnet(),
            tip: Some(967_896),
            highest: Some(900_000),
            memory_limit: 1_000_000,
            work_limit: None,
        };
        let (bytes, subject) = payment(&[SOME_WORK; 6]);
        let bundle = Bundle::read(&bytes).expect("the reader reads it");
        let w = one_readings_work(&judgment, &bundle, &subject);
        for limit in [w, w + w / 2, 2 * w, 3 * w + 1, 6 * w] {
            let bounded = Judgment {
                work_limit: Some(limit),
                ..judgment.clone()
            };
            let before = other_work_spent();
            let settled = settle(&bounded, Some(&bundle), &subject);
            let spent = other_work_spent() - before;
            assert!(spent <= 2 * limit, "limit {limit}: spent {spent}");
            match settled {
                None => assert!(6 * w <= limit, "limit {limit}"),
                Some(stop) => {
                    assert_eq!(u64::from(stop.input), limit / w, "limit {limit}");
                    assert!(
                        matches!(stop.settled, Settled::NotJudged { cause, .. } if cause == WORK_BUDGET)
                    );
                }
            }
        }
    }

    /// Over a payment with a txid-only entry written at every position, the
    /// bundle's subject is the last transaction written in full: the one the
    /// stream verifier judges.
    #[test]
    fn the_bundles_subject_is_the_last_transaction_written_in_full() {
        let (bytes, subject) = payment(&[ANY_ERA]);
        let subject = Txid::from_hex(&subject).unwrap();
        let parent_id = sha256d(&raw(&[([0xA0; 32], 0)], &[ANY_ERA, ANY_ERA]));
        // The entries begin after the version, the BUMP and the count.
        let entries_at = 4 + 1 + to_var_int(900_000).len() + 4 + 32;
        let bundle = Bundle::read(&bytes).unwrap();
        assert_eq!(bundle.1, Some(subject));
        // Each entry's length: the parent (format, BUMP index, bytes), then
        // the creator and the subject (format, bytes), in order.
        let parent = raw(&[([0xA0; 32], 0)], &[ANY_ERA, ANY_ERA]);
        let creator = raw(&[(parent_id, 0)], &[ANY_ERA]);
        let held_subject = bundle.0.get(&subject).unwrap().raw.len();
        let mut starts = vec![entries_at + 1];
        for len in [2 + parent.len(), 1 + creator.len(), 1 + held_subject] {
            starts.push(starts.last().unwrap() + len);
        }
        assert_eq!(*starts.last().unwrap(), bytes.len());
        for position in starts {
            let mut with = bytes.clone();
            with[entries_at] += 1;
            let mut id_only = vec![2u8];
            id_only.extend_from_slice(&parent_id);
            with.splice(position..position, id_only);
            let bundle = Bundle::read(&with).unwrap();
            assert_eq!(bundle.1, Some(subject), "id-only entry at byte {position}");
        }
    }

    /// The bundle's whole read is bounded: past its parse budget it is
    /// not read, and the cause is `memoryBudget`; within the budget the door
    /// applies (the output check's) every payment here reads.
    #[test]
    fn a_bundle_past_its_parse_budget_is_not_judged_memory_budget() {
        let (bytes, _) = payment(&[ANY_ERA, ANY_ERA]);
        assert!(Bundle::read(&bytes).is_ok());
        assert_eq!(
            Bundle::read_under(&bytes, &BeefParseBudget::per_element_overhead_multiple(1)).err(),
            Some(MEMORY_BUDGET)
        );
        assert_eq!(Bundle::read(&bytes[..bytes.len() - 1]).err(), Some(OTHER));
    }

    /// The wire of a payment not final and of a coinbase not matured carries
    /// the wallet server's members, `lockTime` and `coinbaseHeight`.
    #[test]
    fn not_final_and_an_immature_coinbase_carry_the_servers_members() {
        use crate::verdict::UnverifiableReason;
        let refused = |why: &str| UnverifiableReason::SpendRefused {
            offset: 7,
            txid: "ab".repeat(32),
            input: Some(2),
            why: why.into(),
        };
        let not_final = refused("NonFinal { lock_time: 800051 }")
            .node_answer()
            .unwrap();
        assert_eq!(
            not_final.data(),
            serde_json::json!({"code": NOT_FINAL_CODE, "txid": "ab".repeat(32),
                "input": null, "lockTime": 800_051})
        );
        let immature = refused("PrematureCoinbase { height: 800000 }")
            .node_answer()
            .unwrap();
        assert_eq!(
            immature.data(),
            serde_json::json!({"code": IMMATURE_COINBASE_CODE, "txid": "ab".repeat(32),
                "input": 2, "coinbaseHeight": 800_000})
        );
        let script = refused("Script(\"x\")").node_answer().unwrap();
        assert_eq!(
            script.data(),
            serde_json::json!({"code": SPEND_REFUSED_CODE, "txid": "ab".repeat(32), "input": 2})
        );
    }

    /// The bundle holds one copy of each transaction, the first written, as
    /// the stream verifier does: a payment with a transaction written again
    /// settles as the same payment written once.
    #[test]
    fn a_repeated_transaction_settles_as_the_bundle_without_the_repeat() {
        let judgment = Judgment {
            chain: ChainParams::mainnet(),
            tip: Some(967_896),
            highest: Some(900_000),
            memory_limit: 1_000_000,
            work_limit: None,
        };
        for locks in [&[ANY_ERA][..], &[NEWER_ONLY][..]] {
            let (once, subject) = payment(locks);
            // The proven parent written again, raw, with no proof, before the
            // subject: entries 0 (parent), 1 (creator), then the repeat.
            let parent = raw(&[([0xA0; 32], 0)], &[ANY_ERA, ANY_ERA]);
            let mut twice = once.clone();
            // The entry count is the byte after the BUMP: 3 entries become 4.
            let count_at = 4 + 1 + bsv_sdk::primitives::to_var_int(900_000).len() + 4 + 32;
            assert_eq!(twice[count_at], 3);
            twice[count_at] = 4;
            let subject_raw = {
                let b = Bundle::read(&once).unwrap();
                b.0.get(&Txid::from_hex(&subject).unwrap())
                    .unwrap()
                    .raw
                    .clone()
            };
            let at = twice.len() - subject_raw.len() - 1;
            let mut repeat = vec![0u8];
            repeat.extend_from_slice(&parent);
            twice.splice(at..at, repeat);
            let a = settle(&judgment, Some(&Bundle::read(&once).unwrap()), &subject);
            let b = settle(&judgment, Some(&Bundle::read(&twice).unwrap()), &subject);
            assert_eq!(format!("{a:?}"), format!("{b:?}"), "{locks:?}");
        }
    }
}
