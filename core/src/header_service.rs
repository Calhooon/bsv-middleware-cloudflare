//! The header service as a trait: the one seam SPV needs.
//!
//! The core never names a URL. A host implements [`HeaderService`] over
//! whatever it has (an HTTP header service, a service binding, a cached
//! header store, a fixture), and passes it as `Some(&service)`; passing
//! `None` is [`PaymentVerdict::NoHeaderService`](crate::PaymentVerdict::NoHeaderService),
//! fail closed, before any other check.

pub use bsv_sdk::block::ChainParams;
pub use bsv_sdk::transaction::beef_stream::ChainTip;
use std::collections::HashMap;
use std::fmt;
use std::future::Future;

/// A block header's merkle root as the service reports it: hex, compared
/// case-insensitively. Deliberately NOT validated on construction: a service
/// that answers an unparseable root is treated as answering a DIFFERENT root
/// (`RootMismatch`, a fraud signal), never as an outage (`Unverifiable`, a
/// refusal the host may let the client retry).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleRoot(String);

impl MerkleRoot {
    /// Wrap the hex the service answered, verbatim.
    pub fn new(hex: impl Into<String>) -> Self {
        Self(hex.into())
    }

    /// The hex as answered.
    pub fn as_hex(&self) -> &str {
        &self.0
    }

    /// Whether this root is `other` (case-insensitive hex compare).
    pub fn matches(&self, other: &str) -> bool {
        self.0.eq_ignore_ascii_case(other)
    }
}

impl From<String> for MerkleRoot {
    fn from(hex: String) -> Self {
        Self(hex)
    }
}

impl From<&str> for MerkleRoot {
    fn from(hex: &str) -> Self {
        Self(hex.to_string())
    }
}

/// Why the service could not answer: an outage, a timeout, an HTTP error,
/// an unparseable body. Carried into
/// [`PaymentVerdict::Unverifiable`](crate::PaymentVerdict::Unverifiable) (a
/// refusal) as the reason, so the host's log and response body say what
/// happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceError(String);

impl ServiceError {
    /// A service error with its reason.
    pub fn new(reason: impl Into<String>) -> Self {
        Self(reason.into())
    }

    /// The reason.
    pub fn reason(&self) -> &str {
        &self.0
    }

    /// This error with the wait the service asked before the next call (its
    /// `Retry-After`), in seconds. The reason carries it, as its last words
    /// (` (retry after 30 s)`), so it reaches the payment check's answer:
    /// [`UnverifiableReason::retry_after_seconds`](crate::UnverifiableReason::retry_after_seconds).
    #[must_use]
    pub fn with_retry_after_seconds(self, seconds: u64) -> Self {
        Self(format!("{}{WAIT_MARK}{seconds}{WAIT_END}", self.0))
    }

    /// The wait the service asked, in seconds, when the reason carries one.
    pub fn retry_after_seconds(&self) -> Option<u64> {
        asked_wait(&self.0)
    }
}

/// What the wait a service asked stands between, at a reason's end.
const WAIT_MARK: &str = " (retry after ";
const WAIT_END: &str = " s)";

/// The wait a reason ends with, in seconds, as
/// [`ServiceError::with_retry_after_seconds`] writes it.
pub(crate) fn asked_wait(reason: &str) -> Option<u64> {
    let (_, seconds) = reason.strip_suffix(WAIT_END)?.rsplit_once(WAIT_MARK)?;
    if !seconds.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    seconds.parse().ok()
}

impl fmt::Display for ServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ServiceError {}

/// A source of block-header merkle roots by height.
///
/// `Ok(Some(root))` is the header at `height`; `Ok(None)` means the service
/// has no header at that height yet (not indexed); `Err` means it could not
/// answer. Either leaves the root unchecked, and the verdict is
/// [`Unverifiable`](crate::PaymentVerdict::Unverifiable), a refusal (fail
/// closed), unless a root the service answered is a mismatch; `Err` also ends
/// the asking for that payment. A root that differs is
/// [`RootMismatch`](crate::PaymentVerdict::RootMismatch).
///
/// The future is whatever the implementation returns (no `Send` bound is
/// imposed, so a single-threaded wasm host and a multi-threaded native host
/// both fit); the verifier is generic over the service, never boxed.
pub trait HeaderService {
    /// Active tip and network context. Absence declines contextual checks.
    fn mining_tip(&self) -> impl Future<Output = Result<Option<ChainTip>, ServiceError>> {
        std::future::ready(Ok(None))
    }

    /// The merkle root of the block at `height`.
    fn merkle_root(
        &self,
        height: u32,
    ) -> impl Future<Output = Result<Option<MerkleRoot>, ServiceError>>;

    /// The merkle roots of the blocks at `heights`, asked in one call: what
    /// the payment check asks for the heights a payment's proofs give, at
    /// most 1,000 of them a call, each once, lowest first.
    ///
    /// `Ok(Some(roots))` holds a root for each height the service has a
    /// header at; a height absent from it is one the service has no header at
    /// yet, as `Ok(None)` of [`merkle_root`](Self::merkle_root): unanswered,
    /// never a denial. `Err` means the service could not answer, and the
    /// check asks nothing more of it for that payment. `Ok(None)`, the
    /// default, means the service has no such call: the check reads
    /// [`merkle_root`](Self::merkle_root) at each height once, up to the
    /// first `Err`.
    fn merkle_roots(
        &self,
        heights: &[u32],
    ) -> impl Future<Output = Result<Option<HashMap<u32, MerkleRoot>>, ServiceError>> {
        let _ = heights;
        std::future::ready(Ok(None))
    }

    /// The chain whose headers this service holds: the parameters (the
    /// Genesis and Chronicle activations among them) the payment check
    /// judges a payment's scripts under, the node's word of the spend's era.
    /// Mainnet's unless a host on another chain says otherwise: a service of
    /// another chain that does not say so is judged under mainnet's
    /// activation heights.
    fn chain_params(&self) -> ChainParams {
        ChainParams::mainnet()
    }

    /// The active tip's height alone: what the payment check asks where only
    /// the spend's era is in question (no lock time to judge, no coinbase
    /// spent), so the tip's median time and the headers it needs are not
    /// fetched. By default the height of [`mining_tip`](Self::mining_tip); a
    /// service that can answer the height in fewer requests answers it here.
    /// `Ok(None)` and `Err` are no tip: the spend's era is the latest
    /// activation the chain's parameters know.
    fn tip_height(&self) -> impl Future<Output = Result<Option<u32>, ServiceError>> {
        let tip = self.mining_tip();
        async move { tip.await.map(|tip| tip.map(|t| t.height)) }
    }
}

impl<H: HeaderService + ?Sized> HeaderService for &H {
    fn mining_tip(&self) -> impl Future<Output = Result<Option<ChainTip>, ServiceError>> {
        (**self).mining_tip()
    }

    fn merkle_root(
        &self,
        height: u32,
    ) -> impl Future<Output = Result<Option<MerkleRoot>, ServiceError>> {
        (**self).merkle_root(height)
    }

    fn merkle_roots(
        &self,
        heights: &[u32],
    ) -> impl Future<Output = Result<Option<HashMap<u32, MerkleRoot>>, ServiceError>> {
        (**self).merkle_roots(heights)
    }

    fn chain_params(&self) -> ChainParams {
        (**self).chain_params()
    }

    fn tip_height(&self) -> impl Future<Output = Result<Option<u32>, ServiceError>> {
        (**self).tip_height()
    }
}

/// A header service made of one lookup closure: `Fn(height) -> Future`. For a
/// fixture, a cache, or a host whose lookup is a function already. It has no
/// tip and names no chain: it judges under mainnet's activation heights,
/// each spend at the latest activation they know; a host on another chain,
/// or one with a tip, implements [`HeaderService`] itself.
pub struct LookupFn<F>(pub F);

impl<F, Fut> HeaderService for LookupFn<F>
where
    F: Fn(u32) -> Fut,
    Fut: Future<Output = Result<Option<MerkleRoot>, ServiceError>>,
{
    fn merkle_root(
        &self,
        height: u32,
    ) -> impl Future<Output = Result<Option<MerkleRoot>, ServiceError>> {
        (self.0)(height)
    }
}

/// The type to name when there is no service: `None::<&NoService>`. Its
/// lookup is never reached by the verifier (a `None` service is refused
/// before any lookup); should a host pass `Some(&NoService)` by mistake,
/// every lookup errors, so every root goes unchecked and the verdict is
/// `Unverifiable`, never `Verified`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NoService;

impl HeaderService for NoService {
    fn merkle_root(
        &self,
        _height: u32,
    ) -> impl Future<Output = Result<Option<MerkleRoot>, ServiceError>> {
        std::future::ready(Err(ServiceError::new("no header service configured")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merkle_root_compares_case_insensitively_and_keeps_its_hex() {
        let root = MerkleRoot::new("AbCd");
        assert_eq!(root.as_hex(), "AbCd");
        assert!(root.matches("abcd"));
        assert!(root.matches("ABCD"));
        assert!(!root.matches("abce"));
        assert!(!MerkleRoot::from("").matches("abcd"));
        assert_eq!(MerkleRoot::from("ef".to_string()), MerkleRoot::new("ef"));
    }

    #[test]
    fn service_error_carries_its_reason() {
        let e = ServiceError::new("header service HTTP 503 at height 7");
        assert_eq!(e.reason(), "header service HTTP 503 at height 7");
        assert_eq!(e.to_string(), e.reason());
        let boxed: Box<dyn std::error::Error> = Box::new(e);
        assert!(boxed.to_string().contains("503"));
    }

    #[test]
    fn service_error_carries_the_wait_the_service_asked() {
        let plain = ServiceError::new("header service HTTP 429 at height 7");
        assert_eq!(plain.retry_after_seconds(), None);
        let e = plain.with_retry_after_seconds(30);
        assert_eq!(e.retry_after_seconds(), Some(30));
        assert_eq!(
            e.reason(),
            "header service HTTP 429 at height 7 (retry after 30 s)"
        );
        for no_wait in [
            "",
            " (retry after  s)",
            " (retry after +3 s)",
            " (retry after 99999999999999999999999 s)",
            "HTTP 429 (retry after 3 s) at height 7",
        ] {
            let e = ServiceError::new(no_wait);
            assert_eq!(e.retry_after_seconds(), None, "{no_wait}");
        }
    }

    #[tokio::test]
    async fn a_lookup_closure_is_a_service_and_a_reference_to_one_is_too() {
        let fixture = LookupFn(|height: u32| async move {
            if height == 7 {
                Ok(Some(MerkleRoot::new("aa")))
            } else {
                Ok(None)
            }
        });
        assert_eq!(
            fixture.merkle_root(7).await.unwrap(),
            Some(MerkleRoot::new("aa"))
        );
        async fn through<H: HeaderService>(service: H, height: u32) -> Option<MerkleRoot> {
            service.merkle_root(height).await.unwrap()
        }
        assert_eq!(through(&fixture, 8).await, None, "a reference is a service");
        assert_eq!(through(&fixture, 7).await, Some(MerkleRoot::new("aa")));
        assert!(NoService.merkle_root(7).await.is_err());
    }
}
