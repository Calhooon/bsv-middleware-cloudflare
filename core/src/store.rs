//! The single-use stores as traits: a host implements them over its own
//! backend (a KV namespace, a Durable Object, a SQL table, a map in a test).
//!
//! Request nonces, idempotency keys and payment prefixes have separate contracts.
//! [`PaymentNonceStore`] holds BRC-104 request nonces; [`ClaimStore`] holds
//! idempotency keys (never derivation prefixes). [`PaymentPrefixStore`] binds
//! a derivation prefix permanently to its first transaction (M14, BRC-105).
//! All fail closed: a storage fault is `Err`, never a successful claim.
//!
//! # What a backend must offer
//!
//! A claim must be one indivisible step against the backend: a
//! compare-and-set (put-if-absent), a write under a unique constraint whose
//! outcome is read in the same transaction, or a single-threaded actor that
//! owns the key (a Durable Object, a map on one thread). No other claim of
//! the key may come between the read that decides a claim and the write
//! that records it.
//!
//! With the feature `conformance`, [`conformance`] is the kit that runs an
//! implementation against its trait's laws: N simultaneous claims of one key,
//! N simultaneous re-takes of a released key, a release started together
//! with N claims of its key, and N simultaneous releases followed by N
//! simultaneous claims, under several poll schedules at every N from 2 to 33
//! (by default; a host can raise the sizes and the hold), the sequential
//! laws, and fail-closed faults. Its docs list every pair of a trait's
//! operations and the law that runs it, or why there is none. It can show
//! that a store races; it cannot show that a store never does.

use std::fmt;
use std::future::Future;

#[cfg(feature = "conformance")]
pub mod conformance;

/// Legacy KV namespace for payment derivation prefixes.
#[deprecated(since = "0.4.0", note = "use PaymentPrefixStore for payment prefixes")]
pub const PAYMENT_NONCE_SCOPE: &str = "payment-derivation-prefix";

/// A storage fault. The store could not say whether the value was fresh.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreError(String);

impl StoreError {
    /// A storage fault with its reason.
    pub fn new(reason: impl Into<String>) -> Self {
        Self(reason.into())
    }

    /// The reason.
    pub fn reason(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StoreError {}

/// A store of BRC-104 request nonces, scoped by session.
/// Never use this trait for payment derivation prefixes.
///
/// `try_consume` must be atomic against the backend (see the module docs:
/// a compare-and-set, a unique constraint, or a single-threaded actor);
/// `conformance::nonce_store` (feature `conformance`) checks it.
pub trait PaymentNonceStore {
    /// Records `nonce` (within `scope`) as consumed, once.
    ///
    /// `Ok(true)`: first use, proceed. `Ok(false)`: already recorded, a
    /// replay, reject. `Err`: the store could not answer; the caller fails
    /// closed. `ttl_seconds = None` retains the record indefinitely.
    fn try_consume(
        &self,
        scope: &str,
        nonce: &str,
        ttl_seconds: Option<u64>,
    ) -> impl Future<Output = Result<bool, StoreError>>;

    /// Best-effort release of a consumed value, so an honest client can
    /// retry after a step that failed before taking effect. Releasing never
    /// grants replay value: the value still has to pass every check again.
    fn release(&self, scope: &str, nonce: &str) -> impl Future<Output = Result<(), StoreError>>;
}

/// An atomic idempotency claim keyed by one string, such as a refund-once key.
/// Never use this trait for payment derivation prefixes.
///
/// `claim` must be atomic against the backend (see the module docs: a
/// compare-and-set, a unique constraint, or a single-threaded actor);
/// `conformance::claim_store` (feature `conformance`) checks it.
pub trait ClaimStore {
    /// Claim `key` for `agent` (recorded for diagnostics only).
    ///
    /// `Ok(true)`: this call won the claim. `Ok(false)`: already claimed, a
    /// concurrent or sequential duplicate. `Err`: storage fault.
    fn claim(&self, key: &str, agent: &str) -> impl Future<Output = Result<bool, StoreError>>;

    /// Release a claim (best-effort), so the same key can be claimed again.
    fn release(&self, key: &str) -> impl Future<Output = Result<(), StoreError>>;
}

/// The result of claiming a permanently transaction-bound payment prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrefixClaim {
    /// A fresh binding: no record held this prefix. A store whose re-take is
    /// not exclusive also answers `Won` to the bound transaction re-taking its
    /// released attempt.
    Won,
    /// The bound transaction re-taking its released attempt (an attempt whose
    /// wallet call ended in an error), answered to one re-take alone. A door
    /// serves a wallet answer of `accepted: true, isMerge: true` on this claim
    /// and on no other. A store answers `Retaken` only when its re-take is
    /// exact (one indivisible step, as its claim) and every door that shares
    /// the wallet identity claims its prefixes through it; any other store
    /// answers such a re-take `Won`.
    Retaken,
    /// The bound transaction already holds or has served this prefix.
    SameTransaction,
    /// Another transaction bound this prefix first, even if released.
    OtherTransaction,
    /// A legacy consumed record with no transaction binding. Refuse reuse.
    Unknown,
}

/// One attempt's mark on a payment prefix: 128 random bits drawn from the
/// platform's generator when the attempt takes or re-takes the prefix. A
/// store that binds its releases writes it beside the binding, and frees a
/// hold only for the release that carries it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct AttemptToken([u8; 16]);

impl AttemptToken {
    /// A fresh token from the platform's generator (the OS source; on
    /// wasm32, the host's `getrandom` backend, `crypto.getRandomValues` in a
    /// Worker). A generator that cannot answer is a storage fault: the take
    /// fails closed.
    pub fn random() -> Result<Self, StoreError> {
        let mut bytes = [0u8; 16];
        getrandom::getrandom(&mut bytes)
            .map_err(|e| StoreError::new(format!("attempt token: {e}")))?;
        Ok(Self(bytes))
    }

    /// The token of these bytes (a store reading back what it wrote).
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The token's bytes.
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// The token as 32 lowercase hex characters.
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// The token written as 32 lowercase hex characters, or `None`.
    pub fn from_hex(text: &str) -> Option<Self> {
        if text.len() != 32 || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return None;
        }
        let mut bytes = [0u8; 16];
        hex::decode_to_slice(text, &mut bytes).ok()?;
        Some(Self(bytes))
    }
}

impl fmt::Debug for AttemptToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AttemptToken({})", self.to_hex())
    }
}

/// The hold one attempt has on a payment prefix: the prefix, the bound
/// transaction and the attempt's token. [`PaymentPrefixStore::take_prefix`]
/// hands it back for a claim the attempt won or re-took, and
/// [`PaymentPrefixStore::release_hold`] consumes it: the type is neither
/// `Clone` nor `Copy`, so safe code releases one hold once. A store frees
/// the prefix only for the attempt whose token it holds; a hold kept past
/// a re-take by another attempt frees nothing.
#[derive(Debug, PartialEq, Eq)]
pub struct PrefixHold {
    prefix: String,
    txid: String,
    token: Option<AttemptToken>,
}

impl PrefixHold {
    /// The hold of the attempt that wrote `token` for `prefix` and `txid`
    /// (for a store's own `take_prefix`, and a host that keeps the parts of
    /// a hold and makes it again later: the store still frees only the
    /// attempt whose token it holds).
    pub fn new(prefix: impl Into<String>, txid: impl Into<String>, token: AttemptToken) -> Self {
        Self {
            prefix: prefix.into(),
            txid: txid.into(),
            token: Some(token),
        }
    }

    /// A hold with no token: what the default `take_prefix` of a store
    /// that does not bind its releases hands back.
    pub fn unbound(prefix: impl Into<String>, txid: impl Into<String>) -> Self {
        Self {
            prefix: prefix.into(),
            txid: txid.into(),
            token: None,
        }
    }

    /// The derivation prefix held.
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// The transaction the prefix is bound to.
    pub fn txid(&self) -> &str {
        &self.txid
    }

    /// The attempt's token; `None` for a hold of a store that does not bind
    /// its releases.
    pub fn token(&self) -> Option<AttemptToken> {
        self.token
    }
}

/// What [`PaymentPrefixStore::take_prefix`] answers.
#[derive(Debug, PartialEq, Eq)]
pub enum PrefixTake {
    /// `Won` or `Retaken`: this attempt holds the prefix until it releases
    /// the hold.
    Held {
        /// [`PrefixClaim::Won`] or [`PrefixClaim::Retaken`].
        claim: PrefixClaim,
        /// The attempt's hold, for [`PaymentPrefixStore::release_hold`].
        hold: PrefixHold,
    },
    /// `SameTransaction`, `OtherTransaction` or `Unknown`: no hold.
    NotHeld(PrefixClaim),
}

impl PrefixTake {
    /// `Held` with `hold` for a `Won` or `Retaken` claim, `NotHeld` for any
    /// other (the hold is dropped).
    pub fn of(claim: PrefixClaim, hold: PrefixHold) -> Self {
        match claim {
            PrefixClaim::Won | PrefixClaim::Retaken => PrefixTake::Held { claim, hold },
            other => PrefixTake::NotHeld(other),
        }
    }

    /// The claim's word.
    pub fn claim(&self) -> PrefixClaim {
        match self {
            PrefixTake::Held { claim, .. } | PrefixTake::NotHeld(claim) => *claim,
        }
    }
}

/// What [`PaymentPrefixStore::release_hold`] answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldRelease {
    /// The attempt's hold was freed: the bound transaction may re-take it.
    Freed,
    /// Nothing changed: the hold was not this attempt's to free (it was
    /// released already, or another attempt has re-taken the prefix).
    Unchanged,
    /// The store does not bind a release to its attempt (it implements
    /// only `claim_prefix` and `release_prefix`): it released by prefix and
    /// transaction, and cannot say whether a hold changed. The conformance
    /// kit fails such a store.
    Unbound,
}

/// A permanent binding from a BRC-29 derivation prefix to its first subject txid.
///
/// Claim atomically before any wallet call. Only the bound txid can re-take a
/// released record, answered [`PrefixClaim::Retaken`] by an exact store and
/// [`PrefixClaim::Won`] by one whose re-take is not exclusive. Held and served
/// records refuse even that txid. Records never expire. Storage faults are
/// `Err`; callers must fail closed.
///
/// # What a backend must offer
///
/// `claim_prefix` decides the binding in one indivisible step: a
/// compare-and-set on the record, an upsert under the prefix's unique key
/// whose result is read in the same transaction (the adapter's
/// `D1PrefixStore`: one upsert between two classifying reads in one D1 batch), or
/// a single-threaded actor that owns the prefix. No other claim of the
/// prefix may come between the read that decides and the write that
/// records.
///
/// # Showing it
///
/// With the feature `conformance`, `conformance::prefix_store` runs the
/// trait's laws against an implementation: N claims of one prefix by one
/// transaction and by N transactions, N re-takes of a released prefix by
/// its own transaction, a release started together with N claims of its
/// prefix, and N releases started together followed by N re-takes, each
/// driven under each schedule of `conformance::schedules` (reversed,
/// lockstep, each claim held ahead in turn, seeded random orders) at every
/// N from 2 to 33 by default; the sequential laws below; a legacy record; a
/// fault that is `Err`. In a host's tests:
///
/// ```ignore
/// // [dev-dependencies] bsv-middleware-core = { version = "0.4.5", features = ["conformance"] }
/// use bsv_middleware_core::store::conformance;
/// conformance::prefix_store(&my_store, "run-1").run().await.unwrap();
/// ```
pub trait PaymentPrefixStore {
    /// Claim `prefix` for `txid`; `agent` is diagnostic metadata only.
    fn claim_prefix(
        &self,
        prefix: &str,
        txid: &str,
        agent: &str,
    ) -> impl Future<Output = Result<PrefixClaim, StoreError>>;

    /// Release this txid's attempt after an internalize error, by prefix
    /// and transaction, with no attempt named. Retain the binding forever; a
    /// different txid must never become eligible. A store that binds its
    /// releases never frees a hold taken by [`take_prefix`](Self::take_prefix)
    /// through this call.
    #[deprecated(
        since = "0.5.1",
        note = "release the hold take_prefix handed back: release_hold(hold) frees only that attempt"
    )]
    fn release_prefix(
        &self,
        prefix: &str,
        txid: &str,
    ) -> impl Future<Output = Result<(), StoreError>>;

    /// Claim `prefix` for `txid` as one attempt: the claim's word, and for
    /// `Won` or `Retaken` the attempt's [`PrefixHold`]. A store that binds
    /// its releases writes a fresh [`AttemptToken`] on every take and
    /// re-take, and frees the prefix only for [`release_hold`](Self::release_hold)
    /// with that attempt's hold.
    ///
    /// The default (a store that implements only `claim_prefix` and
    /// `release_prefix`) claims with `claim_prefix` and hands back a hold
    /// with no token ([`PrefixHold::unbound`]).
    fn take_prefix(
        &self,
        prefix: &str,
        txid: &str,
        agent: &str,
    ) -> impl Future<Output = Result<PrefixTake, StoreError>> {
        async move {
            let claim = self.claim_prefix(prefix, txid, agent).await?;
            Ok(PrefixTake::of(claim, PrefixHold::unbound(prefix, txid)))
        }
    }

    /// Release one attempt's hold after an internalize error: the prefix is
    /// freed for a re-take by its bound transaction only if this attempt
    /// still holds it (`Freed`); a hold released already, or kept past a
    /// re-take by another attempt, changes nothing (`Unchanged`).
    ///
    /// The default releases with `release_prefix` and answers `Unbound`.
    fn release_hold(
        &self,
        hold: PrefixHold,
    ) -> impl Future<Output = Result<HoldRelease, StoreError>> {
        async move {
            #[allow(deprecated)]
            self.release_prefix(hold.prefix(), hold.txid()).await?;
            Ok(HoldRelease::Unbound)
        }
    }
}

/// One prefix's record in [`MemoryStore`]: the bound transaction, whether
/// its attempt is released, and the token of the attempt that holds it
/// (`None` when `claim_prefix` took it).
type PrefixRecord = (String, bool, Option<AttemptToken>);

/// An in-memory [`PaymentPrefixStore`], [`PaymentNonceStore`] and [`ClaimStore`].
/// Prefixes use a map of `(txid, released, attempt token)`; other keys use a `HashSet`
/// insert, which is a genuine put-if-absent on one thread. For tests and
/// single-process hosts; a fault can be injected to exercise fail-closed
/// paths.
#[derive(Default)]
pub struct MemoryStore {
    seen: std::cell::RefCell<std::collections::HashSet<String>>,
    prefixes: std::cell::RefCell<std::collections::HashMap<String, PrefixRecord>>,
    fail: std::cell::Cell<bool>,
}

impl MemoryStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Make every call fail with a storage fault (or stop doing so).
    pub fn fail(&self, fail: bool) {
        self.fail.set(fail);
    }

    /// Whether `nonce` under `scope` is recorded as consumed.
    pub fn is_consumed(&self, scope: &str, nonce: &str) -> bool {
        self.seen.borrow().contains(&format!("{scope}:{nonce}"))
    }

    /// The number of recorded values, all scopes and claims.
    pub fn len(&self) -> usize {
        self.seen.borrow().len() + self.prefixes.borrow().len()
    }

    /// Whether nothing is recorded.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn put_if_absent(&self, key: String) -> Result<bool, StoreError> {
        if self.fail.get() {
            return Err(StoreError::new("injected store fault"));
        }
        Ok(self.seen.borrow_mut().insert(key))
    }

    fn remove(&self, key: &str) -> Result<(), StoreError> {
        if self.fail.get() {
            return Err(StoreError::new("injected store fault"));
        }
        self.seen.borrow_mut().remove(key);
        Ok(())
    }
}

impl PaymentNonceStore for MemoryStore {
    fn try_consume(
        &self,
        scope: &str,
        nonce: &str,
        _ttl_seconds: Option<u64>,
    ) -> impl Future<Output = Result<bool, StoreError>> {
        std::future::ready(self.put_if_absent(format!("{scope}:{nonce}")))
    }

    fn release(&self, scope: &str, nonce: &str) -> impl Future<Output = Result<(), StoreError>> {
        std::future::ready(self.remove(&format!("{scope}:{nonce}")))
    }
}

impl ClaimStore for MemoryStore {
    fn claim(&self, key: &str, _agent: &str) -> impl Future<Output = Result<bool, StoreError>> {
        std::future::ready(self.put_if_absent(format!("claim:{key}")))
    }

    fn release(&self, key: &str) -> impl Future<Output = Result<(), StoreError>> {
        std::future::ready(self.remove(&format!("claim:{key}")))
    }
}

impl PaymentPrefixStore for MemoryStore {
    async fn claim_prefix(
        &self,
        prefix: &str,
        txid: &str,
        _agent: &str,
    ) -> Result<PrefixClaim, StoreError> {
        self.take(prefix, txid, None)
    }

    async fn release_prefix(&self, prefix: &str, txid: &str) -> Result<(), StoreError> {
        if self.fail.get() {
            return Err(StoreError::new("injected store fault"));
        }
        if let Some((bound, released, token)) = self.prefixes.borrow_mut().get_mut(prefix) {
            // A hold taken with a token is freed by its own release alone.
            if bound == txid && token.is_none() {
                *released = true;
            }
        }
        Ok(())
    }

    async fn take_prefix(
        &self,
        prefix: &str,
        txid: &str,
        _agent: &str,
    ) -> Result<PrefixTake, StoreError> {
        if self.fail.get() {
            return Err(StoreError::new("injected store fault"));
        }
        let token = AttemptToken::random()?;
        let claim = self.take(prefix, txid, Some(token))?;
        Ok(PrefixTake::of(claim, PrefixHold::new(prefix, txid, token)))
    }

    async fn release_hold(&self, hold: PrefixHold) -> Result<HoldRelease, StoreError> {
        if self.fail.get() {
            return Err(StoreError::new("injected store fault"));
        }
        let mut prefixes = self.prefixes.borrow_mut();
        match prefixes.get_mut(hold.prefix()) {
            Some((bound, released, Some(token)))
                if bound == hold.txid() && !*released && Some(*token) == hold.token() =>
            {
                *released = true;
                Ok(HoldRelease::Freed)
            }
            _ => Ok(HoldRelease::Unchanged),
        }
    }
}

impl MemoryStore {
    /// A take or a re-take, writing `token` (the attempt's, or `None` for
    /// `claim_prefix`) on the record it takes.
    fn take(
        &self,
        prefix: &str,
        txid: &str,
        token: Option<AttemptToken>,
    ) -> Result<PrefixClaim, StoreError> {
        if self.fail.get() {
            return Err(StoreError::new("injected store fault"));
        }
        let mut prefixes = self.prefixes.borrow_mut();
        match prefixes.get_mut(prefix) {
            None => {
                prefixes.insert(prefix.to_string(), (txid.to_string(), false, token));
                Ok(PrefixClaim::Won)
            }
            Some((bound, _, _)) if bound != txid => Ok(PrefixClaim::OtherTransaction),
            Some((_, released, held_by)) if *released => {
                *released = false;
                *held_by = token;
                Ok(PrefixClaim::Retaken)
            }
            Some(_) => Ok(PrefixClaim::SameTransaction),
        }
    }
}

#[cfg(test)]
#[allow(deprecated)] // release_prefix, the release with no attempt, is held to its rule too.
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_nonce_is_consumed_once_per_scope_and_released_on_request() {
        let store = MemoryStore::new();
        assert!(store.try_consume("s", "n", Some(60)).await.unwrap());
        assert!(!store.try_consume("s", "n", Some(60)).await.unwrap());
        assert!(store.try_consume("t", "n", None).await.unwrap(), "scoped");
        assert!(store.is_consumed("s", "n"));
        PaymentNonceStore::release(&store, "s", "n").await.unwrap();
        assert!(!store.is_consumed("s", "n"));
        assert!(store.try_consume("s", "n", None).await.unwrap());
        PaymentNonceStore::release(&store, "s", "never")
            .await
            .unwrap();
        assert_eq!(store.len(), 2);
    }

    #[tokio::test]
    async fn a_claim_is_won_once_and_a_fault_is_never_a_win() {
        let store = MemoryStore::new();
        assert!(store.is_empty());
        assert!(store.claim("prefix-1", "agent-a").await.unwrap());
        assert!(!store.claim("prefix-1", "agent-b").await.unwrap());
        ClaimStore::release(&store, "prefix-1").await.unwrap();
        assert!(store.claim("prefix-1", "agent-b").await.unwrap());
        store.fail(true);
        assert!(store.claim("prefix-2", "a").await.is_err());
        assert!(store.try_consume("s", "n", None).await.is_err());
        assert!(ClaimStore::release(&store, "prefix-1").await.is_err());
        store.fail(false);
        assert!(store.claim("prefix-2", "a").await.unwrap());
    }

    #[tokio::test]
    async fn a_prefix_binds_its_first_txid() {
        let store = MemoryStore::new();
        assert_eq!(
            store.claim_prefix("p", "a", "agent").await.unwrap(),
            PrefixClaim::Won
        );
        assert_eq!(
            store.claim_prefix("p", "a", "agent").await.unwrap(),
            PrefixClaim::SameTransaction
        );
        assert_eq!(
            store.claim_prefix("p", "b", "agent").await.unwrap(),
            PrefixClaim::OtherTransaction
        );
        store.fail(true);
        assert!(store.claim_prefix("fresh", "b", "agent").await.is_err());
        assert!(store.release_prefix("p", "a").await.is_err());
    }

    #[tokio::test]
    async fn a_released_prefix_is_retaken_by_its_own_txid_only() {
        let store = MemoryStore::new();
        assert_eq!(
            store.claim_prefix("p", "a", "agent").await.unwrap(),
            PrefixClaim::Won
        );
        store.release_prefix("p", "b").await.unwrap();
        assert_eq!(
            store.claim_prefix("p", "a", "agent").await.unwrap(),
            PrefixClaim::SameTransaction
        );
        store.release_prefix("p", "a").await.unwrap();
        assert_eq!(
            store.claim_prefix("p", "b", "agent").await.unwrap(),
            PrefixClaim::OtherTransaction
        );
        assert_eq!(
            store.claim_prefix("p", "a", "agent").await.unwrap(),
            PrefixClaim::Retaken
        );
        assert_eq!(
            store.claim_prefix("p", "a", "agent").await.unwrap(),
            PrefixClaim::SameTransaction
        );
        assert_eq!(store.len(), 1);
    }

    /// A release frees only the attempt that took the hold: take, release,
    /// a re-take by a second attempt, then the first attempt's release made
    /// again from its parts: the second attempt still holds the prefix.
    #[tokio::test]
    async fn a_release_frees_only_the_attempt_that_took_the_hold() {
        let store = MemoryStore::new();
        let PrefixTake::Held { claim, hold: first } =
            store.take_prefix("p", "a", "first").await.unwrap()
        else {
            panic!("a fresh take holds")
        };
        assert_eq!(claim, PrefixClaim::Won);
        let kept = PrefixHold::new(first.prefix(), first.txid(), first.token().unwrap());
        assert_eq!(store.release_hold(first).await.unwrap(), HoldRelease::Freed);
        let PrefixTake::Held {
            claim,
            hold: second,
        } = store.take_prefix("p", "a", "second").await.unwrap()
        else {
            panic!("the re-take holds")
        };
        assert_eq!(claim, PrefixClaim::Retaken);
        assert_ne!(
            kept.token(),
            second.token(),
            "each attempt has its own token"
        );
        assert_eq!(
            store.release_hold(kept).await.unwrap(),
            HoldRelease::Unchanged
        );
        assert_eq!(
            store.take_prefix("p", "a", "third").await.unwrap(),
            PrefixTake::NotHeld(PrefixClaim::SameTransaction)
        );
        // The release that takes no token never frees a hold taken with one.
        store.release_prefix("p", "a").await.unwrap();
        assert_eq!(
            store.take_prefix("p", "a", "third").await.unwrap().claim(),
            PrefixClaim::SameTransaction
        );
        let again = PrefixHold::new(second.prefix(), second.txid(), second.token().unwrap());
        assert_eq!(
            store.release_hold(second).await.unwrap(),
            HoldRelease::Freed
        );
        assert_eq!(
            store.release_hold(again).await.unwrap(),
            HoldRelease::Unchanged
        );
        assert_eq!(
            store.take_prefix("p", "a", "third").await.unwrap().claim(),
            PrefixClaim::Retaken
        );
        assert_eq!(
            store.take_prefix("p", "b", "other").await.unwrap(),
            PrefixTake::NotHeld(PrefixClaim::OtherTransaction)
        );
        store.fail(true);
        assert!(store.take_prefix("q", "a", "x").await.is_err());
        assert!(store
            .release_hold(PrefixHold::unbound("p", "a"))
            .await
            .is_err());
    }

    /// A store that implements only the claim and the release by prefix
    /// keeps compiling: its take hands back a hold with no token and its
    /// release of a hold says `Unbound`.
    #[tokio::test]
    async fn a_store_with_only_the_first_pair_answers_unbound() {
        struct OldPair(MemoryStore);
        impl PaymentPrefixStore for OldPair {
            async fn claim_prefix(
                &self,
                p: &str,
                t: &str,
                a: &str,
            ) -> Result<PrefixClaim, StoreError> {
                self.0.claim_prefix(p, t, a).await
            }
            async fn release_prefix(&self, p: &str, t: &str) -> Result<(), StoreError> {
                self.0.release_prefix(p, t).await
            }
        }
        let store = OldPair(MemoryStore::new());
        let PrefixTake::Held { hold, .. } = store.take_prefix("p", "a", "x").await.unwrap() else {
            panic!("a fresh take holds")
        };
        assert_eq!(hold.token(), None);
        assert_eq!(
            store.release_hold(hold).await.unwrap(),
            HoldRelease::Unbound
        );
        assert_eq!(
            store.claim_prefix("p", "a", "x").await.unwrap(),
            PrefixClaim::Retaken
        );
    }

    #[test]
    fn an_attempt_token_is_128_random_bits_written_as_hex() {
        let a = AttemptToken::random().unwrap();
        let b = AttemptToken::random().unwrap();
        assert_ne!(a, b);
        assert_eq!(a.to_hex().len(), 32);
        assert_eq!(AttemptToken::from_hex(&a.to_hex()), Some(a));
        assert_eq!(AttemptToken::from_bytes(*a.as_bytes()), a);
        assert_eq!(AttemptToken::from_hex(&"A".repeat(32)), None);
        assert_eq!(AttemptToken::from_hex(&"a".repeat(31)), None);
        assert!(format!("{a:?}").contains(&a.to_hex()));
    }

    #[test]
    #[allow(deprecated)]
    fn store_error_names_its_reason() {
        let e = StoreError::new("kv 429");
        assert_eq!(e.reason(), "kv 429");
        assert_eq!(e.to_string(), "kv 429");
        assert_eq!(PAYMENT_NONCE_SCOPE, "payment-derivation-prefix");
    }
}
