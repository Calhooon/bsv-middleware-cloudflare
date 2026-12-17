//! The payment check's conformance kit (feature `conformance`): the cases,
//! the stack's coin-era rows and the properties of the exported payment
//! check, run through a host's own door.
//!
//! The kit owns the payments, the roots their header source confirms, the
//! tip and the chain, and the answer each should get. A host runs them
//! through each of its doors by handing [`payment::run`] and
//! [`payment::every_form`] a closure: a [`payment::Case`] to a
//! [`payment::Class`]. It holds no copy of the cases. Enable it in
//! `[dev-dependencies]`; a release build carries none of it. The store's
//! kit is [`crate::store::conformance`].

pub mod payment;
