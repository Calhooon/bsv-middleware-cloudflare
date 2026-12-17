// A test store's take and release of a hold, beside its own claim and
// release by prefix: the token of the attempt that holds each prefix, kept
// in a map next to the store. The kit's attempt law is sequential, so the
// token is written beside the store's own step. Shared by the kit's tests
// through `#[path]`, for stores whose subject is another law.
use std::cell::RefCell;
use std::collections::HashMap;
use std::future::Future;

use bsv_middleware_core::{
    AttemptToken, HoldRelease, PaymentPrefixStore, PrefixClaim, PrefixHold, PrefixTake, StoreError,
};

/// `S` with its releases bound to the attempt that took the hold.
pub struct Bound<'a, S>(pub &'a S, RefCell<HashMap<String, AttemptToken>>);

pub fn bound<S>(store: &S) -> Bound<'_, S> {
    Bound(store, RefCell::default())
}

#[allow(deprecated)] // `release_prefix`, the release with no attempt.
impl<S: PaymentPrefixStore> PaymentPrefixStore for Bound<'_, S> {
    // The store's own futures, made when the kit calls (as the store
    // makes them): the schedules see the store's polls unchanged.
    fn claim_prefix(
        &self,
        prefix: &str,
        txid: &str,
        agent: &str,
    ) -> impl Future<Output = Result<PrefixClaim, StoreError>> {
        self.0.claim_prefix(prefix, txid, agent)
    }

    fn release_prefix(
        &self,
        prefix: &str,
        txid: &str,
    ) -> impl Future<Output = Result<(), StoreError>> {
        // A hold taken with a token is freed by its own release alone.
        let release =
            (!self.1.borrow().contains_key(prefix)).then(|| self.0.release_prefix(prefix, txid));
        async move {
            match release {
                Some(release) => release.await,
                None => Ok(()),
            }
        }
    }

    async fn take_prefix(
        &self,
        prefix: &str,
        txid: &str,
        agent: &str,
    ) -> Result<PrefixTake, StoreError> {
        let claim = self.0.claim_prefix(prefix, txid, agent).await?;
        let token = AttemptToken::random()?;
        if matches!(claim, PrefixClaim::Won | PrefixClaim::Retaken) {
            self.1.borrow_mut().insert(prefix.to_string(), token);
        }
        Ok(PrefixTake::of(claim, PrefixHold::new(prefix, txid, token)))
    }

    async fn release_hold(&self, hold: PrefixHold) -> Result<HoldRelease, StoreError> {
        if self.1.borrow().get(hold.prefix()).copied() != hold.token() {
            return Ok(HoldRelease::Unchanged);
        }
        self.0.release_prefix(hold.prefix(), hold.txid()).await?;
        self.1.borrow_mut().remove(hold.prefix());
        Ok(HoldRelease::Freed)
    }
}
