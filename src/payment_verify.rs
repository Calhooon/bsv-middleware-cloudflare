//! BRC-29 payment verification before internalize: the Workers adapter over
//! `bsv_middleware_core`.
//!
//! The rules live in the core: the pays-us-correctly check
//! ([`bsv_middleware_core::brc29`]), the streaming reader's validity and
//! spends, the proof's presence and the SPV decision
//! ([`bsv_middleware_core::payment_verify`], [`bsv_middleware_core::spv`]),
//! and the six-word verdict ([`PaymentVerdict`]). This module keeps what is
//! bound to this runtime and to the 0.3 API:
//!
//! - [`UrlHeaderService`]: the core's [`HeaderService`] over a
//!   ChainTracks-compatible base URL fetched with Workers `fetch`, behind the
//!   0.3.6 configuration gate (below), and [`HostHeaderService`], the same
//!   requests through a service binding where the host declares one;
//! - [`PaymentVerifyError`], the 0.3 error type, and [`accept_verdict`], the
//!   one visible match that maps the core's words onto it;
//! - the 0.3 functions, name for name and signature for signature, and
//!   [`verify_brc29_payment_verified`] (0.5.0), which hands back the
//!   subject's txid beside the amount.
//!
//! ## The payment's bytes
//!
//! Every verifying door reads at most [`DEFAULT_PAYMENT_BYTES_LIMIT`]
//! bytes of a payment (614,400, measured on the decoded transaction: the
//! BEEF or transaction as bytes, never the length of the header's value or
//! the multipart part that carried them) unless the host names another figure, and
//! refuses a longer one before it parses or verifies any of it (below). A
//! payment within the figure is read through the streaming reader of bsv-rs
//! (`transaction::verify_stream`) twice, for its structure alone and then
//! with the scripts run: every unproven transaction's inputs are executed
//! against the parent outputs the BEEF carries, and an Atomic subject is held
//! to its rule; between the two it is read whole once more by the library's
//! in-memory reader under the proportional parse budget (at most 96 times its
//! bytes), and every proof's root is asked of the header service before any
//! script runs. A refusal of the bytes names the offset and
//! the reader's kind. This crate carries no count bound.
//!
//! A call to the header service, by URL or by a service binding, ends within
//! [`HEADER_SERVICE_TIMEOUT`], and at most [`HEADER_ANSWER_BYTES_LIMIT`] bytes
//! of one header's answer and [`HEADERS_ANSWER_BYTES_LIMIT`] of many headers'
//! are read. Past any of them the lookup is unanswered (`HeaderLookupFailed`),
//! as for a status of 400 or more: the payment is not judged, and never taken.
//!
//! ## What the words map to (0.5.0)
//!
//! | core | adapter | a host answers |
//! |---|---|---|
//! | `Verified { satoshis }` | `Ok(satoshis)` | serve |
//! | `NoHeaderService` | `Err(NoHeaderService)` | 500 `ERR_SERVER_MISCONFIGURED`: a misconfiguration, fix the deployment |
//! | `Unverifiable { reason }`, `reason.is_server_side()` (`HeaderLookupFailed`, `MiningContextUnavailable`) | `Err(Unverifiable { reason })`, warning logged | 503 `ERR_HEADER_SERVICE_UNAVAILABLE`, the quote kept: retry the SAME payment later |
//! | `Unverifiable { reason }`, `reason.is_size_decline()` (`SizeNotJudged`) | `Err(Unverifiable { reason })`, one `payment.not_judged` line logged | 413 `ERR_PAYMENT_SIZE` with [`PaymentVerifyError::size_decline_body`]: NOT JUDGED, longer than the most this host reads of a payment, no verdict on the payment |
//! | `Unverifiable { reason }`, `reason.is_work_decline()` (`WorkNotJudged`) | `Err(Unverifiable { reason })`, one `payment.not_judged` line logged | 422 [`ERR_PAYMENT_WORK`]: NOT JUDGED at this host's work bound, no verdict on the payment |
//! | `Unverifiable { reason }`, `reason.is_memory_decline()` (`MemoryNotJudged`) | `Err(Unverifiable { reason })`, one `payment.not_judged` line logged | 422 `ERR_PAYMENT_MEMORY` with [`PaymentVerifyError::memory_decline_body`]: NOT JUDGED at this host's memory bound, no verdict on the payment |
//! | `Unverifiable { reason }`, `reason.is_not_judged()` (`NotJudged`: a spend this check did not settle under the node's word, or whose parent the payment gives by its id alone, or a transaction its own proof would settle; the cause in `reason.node_answer()`) | `Err(Unverifiable { reason })` | 422 [`ERR_NOT_JUDGED`]: no verdict on the payment; not judged here means ask the wallet's door (`internalizeAction` judges it whole) |
//! | `Unverifiable { reason }`, `SubjectNotLast` (not answered by a door of this crate since 0.8.3, `NotAtomic` coming first; no Atomic prefix, and an unproven entry spends the transaction written last) | `Err(Unverifiable { reason })` | 400 `ERR_SUBJECT_NOT_LAST` with [`PaymentVerifyError::subject_not_last_body`]: the door's own answer, the quote kept: write the payment last |
//! | `Unverifiable { reason }`, `SubjectNotDetermined` (likewise; no Atomic prefix, and the reader cannot tell whether another entry spends the transaction written last: it is also written earlier) | `Err(Unverifiable { reason })` | 400 [`ERR_SUBJECT_NOT_DETERMINED`], the door's own answer, the quote kept: write each transaction once with the payment last, or name the payment with an Atomic prefix |
//! | `Unverifiable { reason }`, `SpendRefused` (a spend judged and refused) | `Err(Unverifiable { reason })` | 400 `ERR_PAYMENT_INVALID`, the quote kept, by the code of `reason.node_answer()`: `ERR_SPEND_REFUSED` of the payment itself or of one it rests on, a new payment may be asked for and the refused one's record is kept; `ERR_NOT_FINAL`, present the same payment again once it is final; `ERR_IMMATURE_COINBASE`, the same payment once the coinbase is mature |
//! | `Unverifiable { reason }`, the payer's bytes (`NotAtomic`, `InvalidBeef`, `NoProof`, `OutputMissing`, `NoTransaction`, `MalformedTransaction`, `KeyDerivation` of the sender's key) | `Err(Unverifiable { reason })` | 400 `ERR_PAYMENT_INVALID`, the quote kept: present the same payment again once it is whole, in the form the reason names |
//! | `Underpaid { paid, required }` | `Err(Underpaid { satoshis: paid, required })` | 400 `ERR_PAYMENT_INVALID`, the quote kept |
//! | `WrongScript { expected, actual }` | `Err(WrongScript { expected, actual })` | 400 `ERR_PAYMENT_INVALID`, the quote kept |
//! | `RootMismatch { height, root }` | `Err(RootMismatch { height, root })` | 400 `ERR_PAYMENT_INVALID`: a fraud signal |
//! | `PaymentFault::KeyDerivation` (the SERVER's key) | `Err(KeyDerivation)` | 500: the host's own fault |
//!
//! "The node's word" in this table and in this crate is what bsv-rs's verifier
//! answers under the node's standard rules; no node is asked.
//!
//! [`PaymentVerifyError::is_server_side`] is the one predicate a host needs
//! for the 503 row: `true` for `Unverifiable` with a server-side reason and
//! for nothing else (`NoHeaderService` is a misconfiguration, 500, not a
//! transient 503).
//!
//! **A header lookup the service cannot answer fails closed (0.4.0).** Once
//! a header service is named, a lookup it cannot answer (unreachable, HTTP
//! error, unparseable body, height not yet indexed) leaves the root
//! unchecked, and an unchecked root is not evidence: the core answers
//! `Unverifiable` with `HeaderLookupFailed { height }` (the lowest such
//! height) and [`accept_verdict`] refuses it. 0.3.x accepted that case with a
//! logged warning; the rule adopted on 2026-10-08 ended that. The refusal is
//! the server's condition, not the client's fault: render it 503-class, keep
//! the quote, and let the client retry the same payment once the service
//! answers.
//!
//! **A missing proof is the payer's (0.5.0, ruled 2026-10-09).** A BEEF that
//! carries no BUMP, a transaction whose input names a parent the BEEF does
//! not carry, a transaction with no input (invalid bytes to the reader since
//! bsv-rs 0.4.1, `InvalidBeef` with the kind `NoInputs` at its leading byte;
//! 0.5.0 on 0.4.0 refused that shape as `NoProof`): the server never
//! fetches a missing proof; the refusal names the transaction whose proof is
//! absent, and the host answers 400 with the quote kept. A spend the script
//! interpreter refuses (`SpendRefused`) is the payer's too. Hosts that want
//! the words themselves call the core (or [`verify_brc29_payment_verdict`])
//! and match them; none of the six may be served on but `Verified`, except
//! the named opt-out's own `Unverifiable` through
//! [`verify_brc29_payment_structural_only`].
//!
//! ## A script this host declines memory for: not judged
//!
//! Every verifying door holds each script it runs to one memory
//! budget ([`DEFAULT_STACK_MEMORY_LIMIT`] unless the host names another). A
//! script the host declines memory for under it is NOT JUDGED: the bound is
//! this host's, not a rule of the chain, and the answer is no verdict on the
//! payment. The core names it [`UnverifiableReason::MemoryNotJudged`], with
//! the unproven transaction whose script was running (the payment itself or
//! one of its ancestors; bsv-rs runs no script of a transaction that carries
//! its own merkle path) and its input (hashed and read from the payer's own
//! bytes), the resource (`Stack`, `AltStack`, `ElementSize`) and the budget
//! in force. This adapter answers it 422 [`ERR_PAYMENT_MEMORY`] with the
//! JSON body of [`PaymentVerifyError::memory_decline_body`] (`code`,
//! `description`, `resource`, `budget`, `txid`, `input`), whose description
//! is one sentence:
//!
//! > Not judged: this host declined memory for the script of input {input}
//! > of transaction {txid}, an unproven transaction in this payment's BEEF
//! > (the payment itself or one of its ancestors). This host's memory bound
//! > is {budget} bytes for one script's run: a bound of this host, not a rule of the
//! > chain, and no verdict on the payment. Present this payment again once
//! > transaction {txid} has its proof; do not pay a second time for it.
//!
//! The way out: present the same payment again once that transaction has its
//! proof. It is never a 5xx
//! and never served. Each door logs one line per such
//! decline (`payment.not_judged code=ERR_PAYMENT_MEMORY resource=... txid=...
//! input=... payer=<the sender's public identity key>`), for a host to count
//! them. The reference verifier runs under no such ceiling and names no
//! budget here. A decline under a WORK bound the host names is not judged
//! as well: `WorkNotJudged`, 422 [`ERR_PAYMENT_WORK`], one `payment.not_judged`
//! line (`code=ERR_PAYMENT_WORK resource=Work`).
//!
//! ## A payment longer than this host reads: not judged
//!
//! Every verifying door reads at most [`DEFAULT_PAYMENT_BYTES_LIMIT`] bytes
//! of a payment, measured on the decoded transaction, unless the host names
//! another figure ([`verify_brc29_payment_budgeted_with_limits`],
//! [`verify_brc29_payment_source_with_limits`]). A door that takes a slice
//! compares its length before any reader is built; a door that takes a
//! source (the multipart transport's [`PaymentTransaction`](crate::middleware::multipart::PaymentTransaction)
//! among them) counts the bytes as it pulls them, stops once it holds one
//! byte past the figure, and hands no reader a byte of a payment past it. A
//! longer payment is NOT JUDGED: the core's
//! [`UnverifiableReason::SizeNotJudged`] (`size`, where the door knows it,
//! and `budget`), answered 413 [`ERR_PAYMENT_SIZE`] with the JSON body of
//! [`PaymentVerifyError::size_decline_body`] (`code`, `description`,
//! `budget`, and `size` where the door knows it), whose description is one
//! sentence:
//!
//! > Not judged: this payment is {size} bytes, and this host reads at most
//! > {budget} bytes of a payment: a bound of this host, not a rule of the
//! > chain, and no verdict on the payment. Present this payment
//! > again after the next block: if its size is unconfirmed ancestry, it will
//! > be smaller. Do not pay a second time for it.
//!
//! (With the size not known: "this payment is more than {budget} bytes, the
//! most this host reads of a payment".) A Worker's isolate is
//! memory-limited, and a door bounds what it reads. An ordinary payment is
//! about a kilobyte (in 727 real payments the median was 1.2 KB and the
//! largest 434 KB); a host that must read a larger payment names its figure. It is
//! never a 5xx and never served. Each door logs one
//! line per such decline (`payment.not_judged code=ERR_PAYMENT_SIZE
//! resource=Size size=<bytes or none> budget=<bytes> payer=<the sender's
//! public identity key>`), for a host to count them.
//!
//! The reference's payment middleware (bsv-blockchain/ts-stack 57c5f13,
//! `packages/middleware/payment-express-middleware`) names a figure for a
//! payment carried in the body, 4 MiB of payment JSON by default
//! (`src/index.ts:368`), refuses a larger part with 413 and the code
//! `ERR_MALFORMED_PAYMENT`, and leaves a header-carried payment's size to
//! the HTTP server. The status here matches the reference's (413). The code
//! differs on purpose: [`ERR_PAYMENT_SIZE`], because the payment is not
//! judged, so it is not malformed. The default here is lower than the
//! reference's.
//!
//! The figure is provisional: it is read again at each bsv-rs pin of this crate and raised to the door's natural figure when a pin allows it.
//!
//! ## Header service: required
//!
//! This crate ships **no** header service of its own, and it never skips SPV
//! silently. `header_url` must name your own ChainTracks-compatible service
//! (for example a ChainTracks deployment you run). `None`, an empty string,
//! [`DEFAULT_CHAINTRACKS_URL`], any other `.invalid` host, a value without
//! an `http://` / `https://` scheme, or a value whose host the gate cannot
//! classify as a real hostname is refused with
//! [`PaymentVerifyError::NoHeaderService`] BEFORE anything else is checked, so
//! a misconfigured deployment rejects every payment loudly instead of
//! accepting unverified ones. The host is normalised (lowercased, trailing
//! dot stripped) before the placeholder comparison, and spellings that would
//! need a URL parser to decode or rewrite (percent-encoding, backslashes,
//! userinfo, whitespace, non-ASCII) are refused rather than guessed at, so
//! no spelling of the placeholder reaches DNS and surfaces as a lookup error
//! instead of as the misconfiguration it is. Adopters that
//! truly have no header service opt out *by name* with
//! [`verify_brc29_payment_structural_only`].
//!
//! | `header_url` | outcome |
//! |---|---|
//! | `None`, `Some("")`, whitespace only | `Err(NoHeaderService)` |
//! | the `.invalid` placeholder (trailing slash or dot or not, any case), any `.invalid` host | `Err(NoHeaderService)` |
//! | no `http://` / `https://` scheme, no host | `Err(NoHeaderService)` |
//! | userinfo (`@`), `%`, `\`, whitespace, control or non-ASCII characters, a non-numeric port, a label that is not a hostname | `Err(NoHeaderService)` |
//! | service unreachable, HTTP error, unparseable answer, height not indexed (the lowest height not answered; nothing more is asked after a call that is not answered) | `Err(Unverifiable { reason: HeaderLookupFailed { height, .. } })`, warning logged (fail-closed; 503-class, the quote kept) |
//! | the header at that height carries a different root | `Err(RootMismatch)` (fail-closed) |
//! | the header carries the proof's root | `Ok(satoshis)` |
//!
//! **Mainnet unless told.** Every function here that takes a `header_url`
//! builds a [`UrlHeaderService`] on mainnet's parameters, and the lookup
//! closure's door judges under mainnet's activation heights with no tip: a
//! host on another chain passes `UrlHeaderService::resolve(..)?.with_chain_params(..)`,
//! or its own [`HeaderService`] naming its chain, to
//! [`verify_brc29_payment_verdict`],
//! [`verify_brc29_payment_source_with_header_service`] or the core's doors.
//!
//! The configuration gate (`resolve_header_service`) is a pure function,
//! pinned by table tests; the per-root decision is the core's
//! (`bsv_middleware_core::spv::decide_root`), pinned there.
//!
//! ## Relation to the payment middleware
//!
//! [`process_payment_with_storage`](crate::process_payment_with_storage)
//! verifies the derivation-prefix HMAC, runs the core's output check
//! (`bsv_middleware_core::verify_payment_output`: script and amount, 0.3.8)
//! on output 0 and decides its words in one match of its own
//! (`middleware::payment`; a server-side `Unverifiable` there is `503
//! ERR_HEADER_SERVICE_UNAVAILABLE` with the quote kept, a payer-side one
//! `400 ERR_INVALID_PAYMENT` with the quote kept), consumes the prefix
//! once, and hands the transaction to the wallet storage
//! server. The storage server's
//! `internalizeAction` checks neither the script nor the amount (the
//! reference keeps the script check in its signer, which is not on this
//! path), so the middleware's check is the only one on it. The middleware
//! does not run the reader or SPV. The full [`verify_brc29_payment`] is
//! for callers that run their **own** payment flow (a custom 402 handler, a
//! pre-charge + refund model, a non-wallet settlement path) and want, locally
//! and before any remote call, an output that pays this server's derived key,
//! carrying at least the quoted satoshis, inside a valid, spendable, proven
//! BEEF.

use crate::transport::cloudflare::body_timer;
use futures::future::Either;
use futures::{Stream, StreamExt};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::time::Duration;

use bsv_middleware_core::{
    HeaderService, LookupFn, MerkleRoot, PaymentFault, PaymentVerdict, ServiceError,
    UnverifiableReason, VerifiedPayment,
};
use bsv_sdk::block::BlockHeader;
use serde::Deserialize;

/// The memory a script's run is allowed at every verifying function of this
/// adapter unless the host names another figure: 16,000,000 bytes in a
/// Worker (wasm32), 32,000,000 on a 64-bit host. The core's constant,
/// re-exported.
pub use bsv_middleware_core::DEFAULT_STACK_MEMORY_LIMIT;

/// The code of the one answer to a script this host declines memory for
/// (HTTP 422): not judged, never a verdict on the payment
/// ([`PaymentVerifyError::response_class`], [`PaymentVerifyError::memory_decline_body`]).
pub const ERR_PAYMENT_MEMORY: &str = "ERR_PAYMENT_MEMORY";

/// The code of a script this host declined work for under its work bound
/// (`WorkNotJudged`): not judged, 422, the host's own answer.
pub const ERR_PAYMENT_WORK: &str = "ERR_PAYMENT_WORK";

/// The code of a spend this check did not judge under the node's word
/// ([`UnverifiableReason::NotJudged`], the wallet server's `ERR_NOT_JUDGED`
/// with its cause, [`UnverifiableReason::node_answer`]): no verdict on the
/// payment, 422. Not judged here means ask the wallet's door: a host hands
/// the payment to the storage server's `internalizeAction`, which judges it
/// whole, and does not refuse its buyer on this answer.
pub const ERR_NOT_JUDGED: &str = "ERR_NOT_JUDGED";

/// The most every verifying function of this adapter reads of a payment
/// unless the host names another figure: 614,400 bytes (600 KiB) of the
/// payment itself, measured on the decoded transaction (the BEEF or
/// transaction as bytes, never the length of the header's value or the
/// multipart part that carried them).
/// A longer payment is refused before it is parsed or verified,
/// [`UnverifiableReason::SizeNotJudged`], answered 413 [`ERR_PAYMENT_SIZE`].
/// A Worker's isolate is memory-limited, and a door bounds what it reads.
/// The core's constant, re-exported.
///
/// The figure is provisional: it is read again at each bsv-rs pin of this crate and raised to the door's natural figure when a pin allows it.
pub use bsv_middleware_core::DEFAULT_PAYMENT_BYTES_LIMIT;

/// The code of the one answer to a payment longer than the most this host
/// reads of a payment (HTTP 413): not judged, never a verdict on the payment
/// ([`PaymentVerifyError::response_class`], [`PaymentVerifyError::size_decline_body`]).
pub const ERR_PAYMENT_SIZE: &str = "ERR_PAYMENT_SIZE";

/// The code of [`UnverifiableReason::SubjectNotLast`], which no door of this
/// crate answers since 0.8.3 (a BEEF with no Atomic prefix is
/// [`UnverifiableReason::NotAtomic`], `ERR_PAYMENT_INVALID`): a payment BEEF
/// whose transaction written last is spent by an unproven entry of the same BEEF
/// (HTTP 400, [`UnverifiableReason::SubjectNotLast`]): the door judges the
/// transaction written last, and the payment is one no unproven entry spends
/// ([`PaymentVerifyError::response_class`], [`PaymentVerifyError::subject_not_last_body`]).
pub const ERR_SUBJECT_NOT_LAST: &str = "ERR_SUBJECT_NOT_LAST";

/// The code of [`UnverifiableReason::SubjectNotDetermined`], which no door of
/// this crate answers since 0.8.3 (likewise): a payment BEEF with no Atomic
/// prefix for which the reader cannot tell whether another entry spends the
/// transaction written last (HTTP 400,
/// [`UnverifiableReason::SubjectNotDetermined`]): never accepted; the payer
/// writes each transaction once with the payment last, or names the payment
/// with an Atomic prefix ([`PaymentVerifyError::response_class`]).
pub const ERR_SUBJECT_NOT_DETERMINED: &str = "ERR_SUBJECT_NOT_DETERMINED";

/// Placeholder header-service base URL: **never a working default.**
///
/// `.invalid` is a reserved top-level domain (RFC 2606) that never resolves.
/// [`verify_brc29_payment`] refuses this value, and every other `.invalid`
/// host, with [`PaymentVerifyError::NoHeaderService`]; the constant exists so
/// a configuration that was never filled in reads as such. Point `header_url`
/// at your own service, one that answers
/// `GET {base}/findHeaderHexForHeight?height={h}` with
/// `{"status":"success","value":{"merkleRoot":"<hex>", ...}}`.
pub const DEFAULT_CHAINTRACKS_URL: &str = "https://chaintracks.invalid";

/// Errors from BRC-29 payment verification.
///
/// Every variant means: reject without internalizing, and no refund is owed
/// (no funds were accepted). Most are the payer's, a 400-class answer with
/// the quote kept. Two are the SERVER's own: [`NoHeaderService`](Self::NoHeaderService)
/// (no usable `header_url`) and a [`KeyDerivation`](Self::KeyDerivation)
/// error naming the server key, which are 500-class (fix the deployment).
/// One is the server's transient condition: [`Unverifiable`](Self::Unverifiable)
/// with a server-side reason ([`is_server_side`](Self::is_server_side)), the
/// header service could not answer, 503-class: nothing charged, the quote
/// kept, the client retries the same payment later.
///
/// Since 0.4.0 this is the adapter's rendering of the core's
/// [`PaymentVerdict`] and [`PaymentFault`] (see the module docs for the
/// mapping). 0.5.0 (breaking): `Unverifiable` carries the core's
/// [`UnverifiableReason`] in place of `{ satoshis, reason: String }`, and the
/// 0.3 variants `BadTransaction`, `MissingOutput` and `BadBeef` are gone: a
/// payer's bytes are an `Unverifiable` reason now (`MalformedTransaction`,
/// `OutputMissing`, `InvalidBeef`, `SpendRefused`, `NoProof`), every one of
/// them payer-side. A host's match: `NoHeaderService` and the server's
/// `KeyDerivation` 500 (the host's own, as is `Source`), `Unverifiable` with
/// `is_server_side()` 503, `Unverifiable` with `is_size_decline()` 413
/// [`ERR_PAYMENT_SIZE`] (not judged: longer than this host reads),
/// `Unverifiable` with `is_memory_decline()` 422
/// [`ERR_PAYMENT_MEMORY`] (not judged at this host's memory bound),
/// `Unverifiable` with `is_work_decline()` 422 [`ERR_PAYMENT_WORK`] (not
/// judged at this host's work bound), `Unverifiable` with `is_not_judged()`
/// 422 [`ERR_NOT_JUDGED`] (ask the wallet's door), everything else 400 (the
/// payer's, quote kept).
#[derive(Debug)]
pub enum PaymentVerifyError {
    /// The output's locking script does not pay the server's derived key.
    WrongScript { expected: String, actual: String },
    /// The output pays the right key but less than the quoted price.
    Underpaid { satoshis: u64, required: u64 },
    /// The SERVER's key does not derive (an invalid server private key, or a
    /// derivation the wallet refused): the host's own fault, 500-class.
    /// Through [`expected_brc29_locking_script`] (the bare helper) either
    /// key's failure is this error; through the verifiers a sender key that
    /// does not derive is `Unverifiable` with
    /// [`UnverifiableReason::KeyDerivation`], the payer's.
    KeyDerivation(String),
    /// A merkle root in the proof does NOT match the block header at that
    /// height: a fraud signal, never an outage.
    RootMismatch { height: u32, root: String },
    /// No usable header service was configured (`header_url` was `None`,
    /// empty, the `.invalid` placeholder, or not an `http(s)://` URL), so SPV
    /// cannot run. Fail-closed: a deployment misconfiguration, never a silent
    /// skip. Pass your own header service, or opt out of SPV by name with
    /// [`verify_brc29_payment_structural_only`].
    NoHeaderService,
    /// Invalid PAYMENT_WORK_LIMIT: the host's own 500 ERR_SERVER_MISCONFIGURED.
    BadWorkLimit { value: String },
    /// The payment cannot be verified; `reason` says what and whose side.
    /// Server-side ([`UnverifiableReason::is_server_side`], the header
    /// service could not answer at `HeaderLookupFailed.height`): fail-closed
    /// since 0.4.0, 503-class (`ERR_HEADER_SERVICE_UNAVAILABLE`), the quote
    /// kept, the client retries the same payment once the service answers.
    /// Payer-side (no Atomic prefix, invalid BEEF bytes, a spend refused, no
    /// proof, no such output, no transaction, a sender key that does not
    /// derive): 400-class, the quote kept. A payment not final yet, or over a
    /// coinbase not matured, is presented again, the same payment, once it
    /// is; only a spend refused of the payment itself or of one it rests on
    /// ends it ([`UnverifiableReason::node_answer`]).
    /// Not judged ([`UnverifiableReason::MemoryNotJudged`], a script this
    /// host declined memory for, [`is_memory_decline`](Self::is_memory_decline)):
    /// 422 [`ERR_PAYMENT_MEMORY`], no verdict on the payment. Not judged
    /// ([`UnverifiableReason::SizeNotJudged`], a payment longer than this
    /// host reads, [`is_size_decline`](Self::is_size_decline)): 413
    /// [`ERR_PAYMENT_SIZE`], no verdict on the payment.
    Unverifiable { reason: UnverifiableReason },
    /// The payment's byte source failed while it was being read: never for
    /// bytes in hand (the 0.5.0 functions take a slice); the arm a host that
    /// streams a body will meet.
    Source(String),
}

impl PaymentVerifyError {
    /// HTTP status and public class for a signed refusal; the quote stays intact.
    pub fn response_class(&self) -> (u16, &'static str) {
        match self {
            Self::NoHeaderService
            | Self::BadWorkLimit { .. }
            | Self::KeyDerivation(_)
            | Self::Source(_) => (500, "ERR_SERVER_MISCONFIGURED"),
            Self::Unverifiable { reason } if reason.is_server_side() => {
                (503, "ERR_HEADER_SERVICE_UNAVAILABLE")
            }
            Self::Unverifiable { reason } if reason.is_memory_decline() => {
                (422, ERR_PAYMENT_MEMORY)
            }
            Self::Unverifiable { reason } if reason.is_work_decline() => (422, ERR_PAYMENT_WORK),
            Self::Unverifiable { reason } if reason.is_size_decline() => (413, ERR_PAYMENT_SIZE),
            Self::Unverifiable { reason } if reason.is_not_judged() => (422, ERR_NOT_JUDGED),
            Self::Unverifiable {
                reason: UnverifiableReason::SubjectNotLast { .. },
            } => (400, ERR_SUBJECT_NOT_LAST),
            Self::Unverifiable {
                reason: UnverifiableReason::SubjectNotDetermined { .. },
            } => (400, ERR_SUBJECT_NOT_DETERMINED),
            Self::Unverifiable { .. }
            | Self::WrongScript { .. }
            | Self::Underpaid { .. }
            | Self::RootMismatch { .. } => (400, "ERR_PAYMENT_INVALID"),
        }
    }

    /// `true` when the server, not the payment, is why the payment was
    /// refused for the moment: [`Unverifiable`](Self::Unverifiable) with a
    /// server-side reason (the header service could not answer). Render it
    /// 503 with the quote kept. `false` for every other variant,
    /// [`NoHeaderService`](Self::NoHeaderService) included: that one is a
    /// misconfiguration, the host's 500, not a transient condition.
    pub fn is_server_side(&self) -> bool {
        matches!(self, PaymentVerifyError::Unverifiable { reason } if reason.is_server_side())
    }

    /// The wait the header service asked before the next call (its
    /// `Retry-After`), in seconds, where it refused a root's lookup and said
    /// one ([`UnverifiableReason::retry_after_seconds`]). A host puts it as
    /// `Retry-After` on its 503, and a wait of its own where this is `None`:
    ///
    /// ```rust,ignore
    /// e if e.is_server_side() => {
    ///     headers.push(("Retry-After".into(), e.retry_after_seconds().unwrap_or(5).to_string()));
    ///     (503, body)
    /// }
    /// ```
    pub fn retry_after_seconds(&self) -> Option<u64> {
        match self {
            Self::Unverifiable { reason } => reason.retry_after_seconds(),
            _ => None,
        }
    }

    /// `true` for [`Unverifiable`](Self::Unverifiable) with
    /// [`UnverifiableReason::NotJudged`]: this check did not judge a spend
    /// under the node's word (its cause in
    /// [`UnverifiableReason::node_answer`]). Answered 422 [`ERR_NOT_JUDGED`];
    /// not judged here means ask the wallet's door.
    pub fn is_not_judged(&self) -> bool {
        matches!(self, PaymentVerifyError::Unverifiable { reason } if reason.is_not_judged())
    }

    /// `true` for [`Unverifiable`](Self::Unverifiable) with
    /// [`UnverifiableReason::MemoryNotJudged`]: this host declined memory for
    /// a script, which was not judged. Answered 422 [`ERR_PAYMENT_MEMORY`]
    /// with [`memory_decline_body`](Self::memory_decline_body).
    pub fn is_memory_decline(&self) -> bool {
        matches!(self, PaymentVerifyError::Unverifiable { reason } if reason.is_memory_decline())
    }

    /// The JSON body of the 422 [`ERR_PAYMENT_MEMORY`] answer, for a memory
    /// decline alone (`None` for every other error): `status`, `code`,
    /// `description`, `resource`, `budget` (the budget in force at the door, bytes),
    /// `txid` (the unproven transaction whose script was running: the
    /// payment itself or one of its ancestors) and `input` (its input).
    ///
    /// The description is the reason's text, one sentence: "Not judged: this
    /// host declined memory for the script of input {input} of transaction
    /// {txid}, an unproven transaction in this payment's BEEF (the payment
    /// itself or one of its ancestors). This host's memory bound is {budget}
    /// bytes for one script's run: a bound of this host, not a rule of the chain, and no
    /// verdict on the payment. Present this payment again once transaction
    /// {txid} has its proof; do not pay a second time for it." (With the input
    /// not known, "for a script of transaction {txid}".)
    ///
    /// A host that maps [`PaymentVerifyError`] to a response itself answers
    /// this body only once it has an arm for it before its catch-all:
    ///
    /// ```rust,ignore
    /// e if e.is_memory_decline() => (422, e.memory_decline_body().unwrap()),
    /// ```
    pub fn memory_decline_body(&self) -> Option<serde_json::Value> {
        let PaymentVerifyError::Unverifiable { reason } = self else {
            return None;
        };
        let UnverifiableReason::MemoryNotJudged {
            txid,
            input,
            resource,
            budget,
            ..
        } = reason
        else {
            return None;
        };
        Some(serde_json::json!({
            "status": "error",
            "code": ERR_PAYMENT_MEMORY,
            "description": reason.to_string(),
            "resource": resource,
            "budget": budget,
            "txid": txid,
            "input": input,
        }))
    }

    /// `true` for [`Unverifiable`](Self::Unverifiable) with
    /// [`UnverifiableReason::SizeNotJudged`]: the payment is longer than the
    /// most this host reads of a payment, and was not judged. Answered 413
    /// [`ERR_PAYMENT_SIZE`] with [`size_decline_body`](Self::size_decline_body).
    pub fn is_size_decline(&self) -> bool {
        matches!(self, PaymentVerifyError::Unverifiable { reason } if reason.is_size_decline())
    }

    /// The JSON body of the 413 [`ERR_PAYMENT_SIZE`] answer, for a size
    /// decline alone (`None` for every other error): `status`, `code`,
    /// `description`, `budget` (the most the door reads of a payment, bytes) and `size`
    /// (the payment's bytes where the door knows them, else absent).
    ///
    /// The description is the reason's text, one sentence: "Not judged: this
    /// payment is {size} bytes, and this host reads at most {budget} bytes of
    /// a payment: a bound of this host, not a rule of the chain, and no
    /// verdict on the payment. Present this payment again after the next
    /// block: if its size is unconfirmed ancestry, it will be smaller. Do not
    /// pay a second time for it."
    /// (With the size not known: "this payment is more than {budget} bytes,
    /// the most this host reads of a payment".)
    ///
    /// A host that maps [`PaymentVerifyError`] to a response itself answers
    /// this body only once it has an arm for it before its catch-all:
    ///
    /// ```rust,ignore
    /// e if e.is_size_decline() => (413, e.size_decline_body().unwrap()),
    /// ```
    pub fn size_decline_body(&self) -> Option<serde_json::Value> {
        let PaymentVerifyError::Unverifiable { reason } = self else {
            return None;
        };
        size_decline_json(reason)
    }

    /// The JSON body of an answer that carries the wallet server's wire
    /// ([`UnverifiableReason::node_answer`]; `None` for every other error):
    /// `status`, `code` (this answer's code, [`response_class`](Self::response_class)),
    /// `description` (the reason's text) and `data`, the storage server's
    /// `data` member for member: `code` (`ERR_SPEND_REFUSED`,
    /// `ERR_NOT_FINAL`, `ERR_IMMATURE_COINBASE` or `ERR_NOT_JUDGED`),
    /// `cause` (NOT JUDGED alone), `txid`, `input`, and `lockTime` or
    /// `coinbaseHeight` where they apply. A host that builds its own body
    /// answers this one with the status [`response_class`](Self::response_class)
    /// names:
    ///
    /// ```rust,ignore
    /// e if e.node_answer_body().is_some() => (e.response_class().0, e.node_answer_body().unwrap()),
    /// ```
    pub fn node_answer_body(&self) -> Option<serde_json::Value> {
        let PaymentVerifyError::Unverifiable { reason } = self else {
            return None;
        };
        let answer = reason.node_answer()?;
        Some(serde_json::json!({
            "status": "error",
            "code": self.response_class().1,
            "description": reason.to_string(),
            "data": answer.data(),
        }))
    }

    /// The JSON body of the 400 [`ERR_SUBJECT_NOT_LAST`] answer, for
    /// [`UnverifiableReason::SubjectNotLast`] alone (`None` for every other
    /// error): `status`, `code`, `description`, `last` (the transaction
    /// written last) and `spentBy` (an entry that spends it), display hex.
    ///
    /// The description is the reason's text: "This door judges the
    /// transaction written last: write the payment last. The transaction
    /// written last is {last}; {spentBy}, written before it, spends it."
    ///
    /// A host that maps [`PaymentVerifyError`] to a response itself answers
    /// this body once it has an arm for it before its catch-all:
    ///
    /// ```rust,ignore
    /// e if e.subject_not_last_body().is_some() => (400, e.subject_not_last_body().unwrap()),
    /// ```
    pub fn subject_not_last_body(&self) -> Option<serde_json::Value> {
        let PaymentVerifyError::Unverifiable { reason } = self else {
            return None;
        };
        subject_not_last_json(reason)
    }
}

/// The 400 body of the door's own answer to a BEEF with no Atomic prefix
/// whose transaction written last an unproven entry spends (`None` for every
/// other reason), the verifier's one shape.
pub(crate) fn subject_not_last_json(reason: &UnverifiableReason) -> Option<serde_json::Value> {
    let UnverifiableReason::SubjectNotLast { last, spent_by } = reason else {
        return None;
    };
    Some(serde_json::json!({
        "status": "error",
        "code": ERR_SUBJECT_NOT_LAST,
        "description": reason.to_string(),
        "last": last,
        "spentBy": spent_by,
    }))
}

/// The 413 body of a size decline (`None` for every other reason), one
/// shape at every door, the middleware's header door included.
pub(crate) fn size_decline_json(reason: &UnverifiableReason) -> Option<serde_json::Value> {
    let UnverifiableReason::SizeNotJudged { size, budget } = reason else {
        return None;
    };
    let mut body = serde_json::json!({
        "status": "error",
        "code": ERR_PAYMENT_SIZE,
        "description": reason.to_string(),
        "budget": budget,
    });
    if let Some(size) = size {
        body["size"] = serde_json::json!(size);
    }
    Some(body)
}

/// The one line a "not judged" decline leaves at the door, for a host to
/// count: for a memory decline the code, the resource, the transaction and
/// input whose script passed the bound; for a size decline the code, the
/// resource `Size`, the payment's bytes (or `none`) and the budget; and the
/// payer's public identity key. `None` for every other reason.
pub(crate) fn not_judged_line(reason: &UnverifiableReason, payer: &str) -> Option<String> {
    if let UnverifiableReason::SizeNotJudged { size, budget } = reason {
        let size = size.map_or_else(|| "none".to_string(), |s| s.to_string());
        return Some(format!(
            "payment.not_judged code={ERR_PAYMENT_SIZE} resource=Size size={size} budget={budget} payer={payer}"
        ));
    }
    if let UnverifiableReason::WorkNotJudged { txid, input, .. } = reason {
        let input = input.map_or_else(|| "none".to_string(), |i| i.to_string());
        return Some(format!(
            "payment.not_judged code={ERR_PAYMENT_WORK} resource=Work txid={txid} input={input} payer={payer}"
        ));
    }
    let UnverifiableReason::MemoryNotJudged {
        txid,
        input,
        resource,
        ..
    } = reason
    else {
        return None;
    };
    let input = input.map_or_else(|| "none".to_string(), |i| i.to_string());
    Some(format!(
        "payment.not_judged code={ERR_PAYMENT_MEMORY} resource={resource} txid={txid} input={input} payer={payer}"
    ))
}

/// Logs [`not_judged_line`] for a memory or size decline: one line per
/// decline, at the door that holds the payer's identity key.
fn note_not_judged(verdict: &PaymentVerdict, payer: &str) {
    if let PaymentVerdict::Unverifiable { reason } = verdict {
        if let Some(line) = not_judged_line(reason, payer) {
            warn_log(&line);
        }
    }
}

impl std::fmt::Display for PaymentVerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PaymentVerifyError::WrongScript { expected, actual } => write!(
                f,
                "Payment output does not pay this server's BRC-29 derived key (expected script {}, got {})",
                expected, actual
            ),
            PaymentVerifyError::Underpaid {
                satoshis,
                required,
            } => write!(
                f,
                "Payment output carries {} satoshis but {} are required",
                satoshis, required
            ),
            PaymentVerifyError::KeyDerivation(msg) => {
                write!(f, "Key derivation failed: {}", msg)
            }
            PaymentVerifyError::RootMismatch { height, root } => write!(
                f,
                "Payment merkle root {} at height {} does not match the block header",
                root, height
            ),
            PaymentVerifyError::BadWorkLimit { value } => write!(f, "Invalid PAYMENT_WORK_LIMIT {value:?}: expected a positive decimal u64"),
            PaymentVerifyError::NoHeaderService => write!(
                f,
                "No header service configured for SPV: pass your own ChainTracks-compatible base URL as header_url, or opt out by name with verify_brc29_payment_structural_only"
            ),
            PaymentVerifyError::Unverifiable { reason } if reason.is_server_side() => write!(
                f,
                "Payment not verified: {}. Refused until the header service answers; nothing was charged and the quote is unchanged, retry the same payment",
                reason
            ),
            PaymentVerifyError::Unverifiable { reason } => {
                write!(f, "Payment not verified: {}", reason)
            }
            PaymentVerifyError::Source(msg) => {
                write!(f, "The payment's byte source failed: {}", msg)
            }
        }
    }
}

impl std::error::Error for PaymentVerifyError {}

/// The core's faults, variant for variant: the host's own.
impl From<PaymentFault> for PaymentVerifyError {
    fn from(fault: PaymentFault) -> Self {
        match fault {
            PaymentFault::KeyDerivation(m) => PaymentVerifyError::KeyDerivation(m),
            PaymentFault::Source(m) => PaymentVerifyError::Source(m),
            // `PaymentFault` is non-exhaustive: a fault the core adds later is
            // still the host's own, rendered by its text.
            other => PaymentVerifyError::KeyDerivation(other.to_string()),
        }
    }
}

/// The one visible match that collapses the core's words to this adapter's
/// 0.3 result: `Verified` is `Ok(satoshis)`, the only `Ok`; every other word
/// is the same-named `Err`. `Unverifiable` is
/// [`PaymentVerifyError::Unverifiable`] with the reason, logged as a warning
/// when it is the server's side (a root that could not be checked is
/// refused, **fail-closed**, 0.4.0; the host renders it 503-class with the
/// quote kept) and as the payer's refusal otherwise (400-class). No path
/// through this function serves with a root unchecked; the named opt-out
/// [`verify_brc29_payment_structural_only`] does not use it for its own
/// `Unverifiable`.
pub fn accept_verdict(verdict: PaymentVerdict) -> std::result::Result<u64, PaymentVerifyError> {
    match verdict {
        PaymentVerdict::Verified { satoshis } => Ok(satoshis),
        PaymentVerdict::Unverifiable { reason } => {
            if reason.is_server_side() {
                warn_log(&format!(
                    "[payment_verify] SPV refused, root unchecked (not served): {}",
                    reason
                ));
            }
            Err(PaymentVerifyError::Unverifiable { reason })
        }
        PaymentVerdict::Underpaid { paid, required } => Err(PaymentVerifyError::Underpaid {
            satoshis: paid,
            required,
        }),
        PaymentVerdict::WrongScript { expected, actual } => {
            Err(PaymentVerifyError::WrongScript { expected, actual })
        }
        PaymentVerdict::NoHeaderService => Err(PaymentVerifyError::NoHeaderService),
        PaymentVerdict::RootMismatch { height, root } => {
            Err(PaymentVerifyError::RootMismatch { height, root })
        }
    }
}

// ─── Header-service configuration (pure) ────────────────────────────

/// The normalised host of an `http://` / `https://` base URL, or `None` when
/// the value cannot be classified as such a URL naming a real host.
///
/// This is deliberately stricter than a WHATWG URL parse. The gate compares
/// the host against the `.invalid` placeholder, so any spelling that a URL
/// parser would decode or rewrite into a different host than this function
/// sees could slip past that comparison and surface at lookup time as a
/// service error (`Unverifiable`, a retryable 503) instead of the
/// misconfiguration it is (`NoHeaderService`, a 500 to fix) (a trailing-dot
/// FQDN, a percent-encoded dot, a backslash before an `@`).
/// The rule is therefore: normalise what can be normalised, refuse what
/// would need decoding, and never guess. After the scheme:
///
/// - the authority is the text up to the first `/`, `?` or `#`;
/// - the whole value must be free of `\`, whitespace and control characters;
/// - the authority must be ASCII and carry no `@` (userinfo: the Fetch
///   standard rejects URL credentials, so an `@` can only be a trick) and
///   no `%` (the gate does not decode, so it accepts nothing that needs it);
/// - the host is either a bracketed IPv6 literal that `Ipv6Addr` parses, or
///   dot-separated labels of ASCII letters, digits and hyphens (no hyphen at
///   a label's ends), with one optional trailing dot (the FQDN marker);
/// - an optional `:port` is a run of decimal digits that fits in 16 bits.
///
/// The host comes back lowercased, without the port, with the trailing dot
/// stripped and an IPv6 literal unbracketed, so the `.invalid` test sees one
/// spelling of each host.
fn header_service_host(base: &str) -> Option<String> {
    if base
        .chars()
        .any(|c| c == '\\' || c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let (scheme, rest) = base.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || !authority.is_ascii() || authority.contains(['@', '%']) {
        return None;
    }
    let (host, port_suffix) = match authority.strip_prefix('[') {
        Some(after_bracket) => {
            let (literal, after) = after_bracket.split_once(']')?;
            literal.parse::<std::net::Ipv6Addr>().ok()?;
            (literal, after)
        }
        None => authority.split_at(authority.find(':').unwrap_or(authority.len())),
    };
    match port_suffix.strip_prefix(':') {
        Some(port) => {
            if port.is_empty()
                || !port.bytes().all(|b| b.is_ascii_digit())
                || port.parse::<u16>().is_err()
            {
                return None;
            }
        }
        None if port_suffix.is_empty() => {}
        None => return None,
    }
    let host = host.to_ascii_lowercase();
    if authority.starts_with('[') {
        return Some(host);
    }
    let name = host.strip_suffix('.').unwrap_or(&host);
    let label_ok = |label: &str| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    if name.is_empty() || !name.split('.').all(label_ok) {
        return None;
    }
    Some(name.to_string())
}

/// The pure configuration gate: the base URL SPV will query, or
/// [`PaymentVerifyError::NoHeaderService`].
///
/// Trims surrounding whitespace and trailing slashes, then refuses `None`,
/// the empty string, anything [`header_service_host`] cannot classify as an
/// `http://` / `https://` URL naming a real host (no scheme, no host,
/// userinfo, percent-encoding, backslashes, whitespace, a port that is not a
/// number, labels that are not a hostname), and any host that normalises
/// (lowercased, trailing dot stripped) to the reserved `.invalid` TLD, which
/// covers [`DEFAULT_CHAINTRACKS_URL`] in any case, with or without a trailing
/// slash or dot. The normalisation runs BEFORE the placeholder comparison, so
/// no spelling of the placeholder reaches DNS. A real but wrong host is NOT
/// caught here: that surfaces as a service error at lookup time and is
/// refused as `Unverifiable` (see the module docs).
fn resolve_header_service(
    header_url: Option<&str>,
) -> std::result::Result<&str, PaymentVerifyError> {
    let base = header_url
        .map(str::trim)
        .unwrap_or("")
        .trim_end_matches('/');
    if base.is_empty() {
        return Err(PaymentVerifyError::NoHeaderService);
    }
    let host = header_service_host(base).ok_or(PaymentVerifyError::NoHeaderService)?;
    if host == "invalid" || host.ends_with(".invalid") {
        return Err(PaymentVerifyError::NoHeaderService);
    }
    Ok(base)
}

// ─── The URL-configured header service ──────────────────────────────

/// `{"status":"success","value":{...}}`
#[derive(Deserialize)]
struct ChainTracksApiResponse {
    status: String,
    value: Option<ChainTracksHeader>,
}

/// Handles both camelCase (`merkleRoot`) and lowercase (`merkleroot`) forms.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChainTracksHeader {
    merkle_root: Option<String>,
    merkleroot: Option<String>,
}

/// Pure half of the header lookup: the merkle root carried by a
/// `findHeaderHexForHeight` response body, or why it cannot be read.
fn parse_header_response(body: &str, height: u32) -> std::result::Result<String, String> {
    let api: ChainTracksApiResponse =
        serde_json::from_str(body).map_err(|e| format!("parse response: {}", e))?;
    if api.status != "success" {
        return Err(format!(
            "header service status '{}' at height {}",
            api.status, height
        ));
    }
    let header = api
        .value
        .ok_or_else(|| format!("no header at height {}", height))?;
    header
        .merkle_root
        .or(header.merkleroot)
        .ok_or_else(|| "response missing merkleRoot".to_string())
}

/// What a header service answered: the status, and the body of an answer
/// below 400 or why it could not be read, and the wait it asked in seconds.
struct Answer {
    status: u16,
    body: std::result::Result<String, String>,
    retry_after: Option<u64>,
}

impl Answer {
    /// Why this answer is read as none: `text`, and the wait it asked.
    fn refused(&self, text: String) -> ServiceError {
        let refused = ServiceError::new(text);
        match self.retry_after {
            Some(seconds) => refused.with_retry_after_seconds(seconds),
            None => refused,
        }
    }
}

/// A `Retry-After` in whole seconds. Its other form, a date, is read as no
/// wait known.
fn retry_after_of(value: &str) -> Option<u64> {
    let value = value.trim();
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

/// Why a request has no answer: it could not be built, or not be sent.
enum Unsent {
    Request(String),
    Fetch(String),
}

/// The base every request through a service binding is written on. A request
/// needs a host name and a binding does not route by it: `.invalid` never
/// resolves (RFC 2606), so this one names no service.
const BOUND_SERVICE_BASE: &str = "https://header-service.invalid";

/// A binding's answer as this crate reads one: worker gives an
/// `http::Response` where a host turns on its `http` feature.
fn response_of<T>(answer: T) -> std::result::Result<worker::Response, Unsent>
where
    T: TryInto<worker::Response>,
    T::Error: std::fmt::Display,
{
    answer.try_into().map_err(|e| Unsent::Fetch(e.to_string()))
}

/// How long one call to a header service takes at most, from the request to
/// the last byte of its answer. Past it the call has no answer: the payment
/// is not judged (503 `ERR_HEADER_SERVICE_UNAVAILABLE`) and never taken.
pub const HEADER_SERVICE_TIMEOUT: Duration = Duration::from_secs(10);

/// The most bytes read of an answer that carries one header, the tip or the
/// chain's name. One header's answer with every number at its largest is 362
/// bytes.
pub const HEADER_ANSWER_BYTES_LIMIT: usize = 16 * 1024;

/// The most bytes read of an answer that carries many headers. The answer
/// for the 1,000 heights one call asks is at most 191,030 bytes: 190 for each
/// `{"height":4294967295,"hex":"<160 digits>"}`, 999 commas and 31 around
/// them.
pub const HEADERS_ANSWER_BYTES_LIMIT: usize = 256 * 1024;

/// `call`'s answer, or none once `timer` ends: [`HEADER_SERVICE_TIMEOUT`]
/// passed.
async fn in_time<T>(
    timer: impl Future<Output = ()>,
    call: impl Future<Output = std::result::Result<T, Unsent>>,
) -> std::result::Result<T, Unsent> {
    futures::pin_mut!(timer, call);
    match futures::future::select(call, timer).await {
        Either::Left((answer, _)) => answer,
        Either::Right(((), _)) => Err(Unsent::Fetch(format!(
            "no answer within {} seconds",
            HEADER_SERVICE_TIMEOUT.as_secs()
        ))),
    }
}

/// An answer's body as text, read as it arrives to at most `limit` bytes:
/// past them the read ends and the answer is one that cannot be read.
async fn read_answer<S, E>(body: S, limit: usize) -> std::result::Result<String, String>
where
    S: Stream<Item = std::result::Result<Vec<u8>, E>>,
    E: std::fmt::Display,
{
    futures::pin_mut!(body);
    let mut read = Vec::new();
    while let Some(chunk) = body.next().await {
        let chunk = chunk.map_err(|e| e.to_string())?;
        if chunk.len() > limit - read.len() {
            return Err(format!("the answer is more than {limit} bytes"));
        }
        read.extend_from_slice(&chunk);
    }
    String::from_utf8(read).map_err(|e| e.to_string())
}

/// `GET url`, sent by [`send`]: one header's answer.
async fn get(
    service: Option<&worker::Fetcher>,
    url: String,
) -> std::result::Result<Answer, Unsent> {
    send(
        service,
        worker::Request::new(&url, worker::Method::Get)
            .map_err(|e| Unsent::Request(e.to_string()))?,
        HEADER_ANSWER_BYTES_LIMIT,
    )
    .await
}

/// `POST url` with the JSON `body`, sent by [`send`]: many headers' answer.
async fn post(
    service: Option<&worker::Fetcher>,
    url: String,
    body: String,
) -> std::result::Result<Answer, Unsent> {
    let request = || {
        let headers = worker::Headers::new();
        headers.set("content-type", "application/json")?;
        let mut init = worker::RequestInit::new();
        init.with_method(worker::Method::Post)
            .with_headers(headers)
            .with_body(Some(wasm_bindgen::JsValue::from_str(&body)));
        worker::Request::new_with_init(&url, &init)
    };
    send(
        service,
        request().map_err(|e| Unsent::Request(e.to_string()))?,
        HEADERS_ANSWER_BYTES_LIMIT,
    )
    .await
}

/// `request`, through `service` where there is one and by Workers `fetch`
/// otherwise, its answer within [`HEADER_SERVICE_TIMEOUT`] and at most `limit`
/// bytes: the one place the two ways of reaching a header service differ.
async fn send(
    service: Option<&worker::Fetcher>,
    request: worker::Request,
    limit: usize,
) -> std::result::Result<Answer, Unsent> {
    in_time(
        body_timer(HEADER_SERVICE_TIMEOUT),
        send_and_read(service, request, limit),
    )
    .await
}

async fn send_and_read(
    service: Option<&worker::Fetcher>,
    request: worker::Request,
    limit: usize,
) -> std::result::Result<Answer, Unsent> {
    let mut response = match service {
        None => worker::Fetch::Request(request)
            .send()
            .await
            .map_err(|e| Unsent::Fetch(e.to_string()))?,
        Some(service) => {
            let answer = service
                .fetch_request(request)
                .await
                .map_err(|e| Unsent::Fetch(e.to_string()))?;
            response_of(answer)?
        }
    };
    let status = response.status_code();
    let asked = response.headers().get("retry-after").ok().flatten();
    let retry_after = asked.as_deref().and_then(retry_after_of);
    let body = if status >= 400 {
        Ok(String::new())
    } else {
        match response.stream() {
            Ok(body) => read_answer(body, limit).await,
            // An answer with no body reads as an empty one.
            Err(_) => Ok(String::new()),
        }
    };
    Ok(Answer {
        status,
        body,
        retry_after,
    })
}

/// The header lookup over `get`: the merkle root the header service reports
/// for the block at `height`, or why it could not answer.
async fn header_root_from<F, Fut>(
    base: &str,
    height: u32,
    get: F,
) -> std::result::Result<String, String>
where
    F: FnOnce(String) -> Fut,
    Fut: Future<Output = std::result::Result<Answer, Unsent>>,
{
    let url = format!("{base}/findHeaderHexForHeight?height={height}");
    let answer = get(url).await.map_err(|e| match e {
        Unsent::Request(e) => format!("request build: {e}"),
        Unsent::Fetch(e) => format!("fetch height {height}: {e}"),
    })?;
    if answer.status >= 400 {
        let text = format!("header service HTTP {} at height {height}", answer.status);
        return Err(answer.refused(text).reason().to_string());
    }
    let body = answer.body.map_err(|e| format!("read response: {e}"))?;
    parse_header_response(&body, height)
}

/// `{"status":"success","value":[{"height":<integer>,"hex":"<the header>"}, ...]}`
#[derive(Deserialize)]
struct HeadersResponse {
    status: String,
    value: Option<Vec<HeaderAtHeight>>,
}

/// One header held: its height, and its 80 bytes as hex.
#[derive(Deserialize)]
struct HeaderAtHeight {
    height: u32,
    hex: String,
}

/// Pure half of the lookup of many heights: the merkle root of each header a
/// `findHeaderHexForHeights` response body carries, or why it cannot be read.
/// A height it does not carry is one the service holds no header at. A header
/// at a height not asked for, two at one height, or one that is not 80 bytes
/// makes the whole answer one that cannot be read.
fn parse_headers_response(
    body: &str,
    heights: &[u32],
) -> std::result::Result<HashMap<u32, MerkleRoot>, String> {
    let api: HeadersResponse =
        serde_json::from_str(body).map_err(|e| format!("parse response: {e}"))?;
    if api.status != "success" {
        return Err(format!("header service status '{}'", api.status));
    }
    let headers = api.value.ok_or("response missing value")?;
    let asked: HashSet<u32> = heights.iter().copied().collect();
    let mut roots = HashMap::with_capacity(headers.len());
    for HeaderAtHeight { height, hex } in headers {
        if !asked.contains(&height) {
            return Err(format!("a header at height {height}, not asked for"));
        }
        let header =
            BlockHeader::from_hex(&hex).map_err(|e| format!("header at height {height}: {e}"))?;
        let root = MerkleRoot::new(header.merkle_root_hex());
        if roots.insert(height, root).is_some() {
            return Err(format!("two headers at height {height}"));
        }
    }
    Ok(roots)
}

/// The lookup of many heights over `post` (a URL and a JSON body): the merkle
/// root at each of `heights` the header service holds a header at, `None`
/// where it has no such route (404 or 405), or why it could not answer.
async fn header_roots_from<F, Fut>(
    base: &str,
    heights: &[u32],
    post: F,
) -> std::result::Result<Option<HashMap<u32, MerkleRoot>>, String>
where
    F: FnOnce(String, String) -> Fut,
    Fut: Future<Output = std::result::Result<Answer, Unsent>>,
{
    let url = format!("{base}/findHeaderHexForHeights");
    let body = serde_json::json!({ "heights": heights }).to_string();
    let answer = post(url, body).await.map_err(|e| match e {
        Unsent::Request(e) => format!("request build: {e}"),
        Unsent::Fetch(e) => format!("fetch heights: {e}"),
    })?;
    match answer.status {
        200 => {}
        404 | 405 => return Ok(None),
        status => {
            let text = format!("header service HTTP {status} for findHeaderHexForHeights");
            return Err(answer.refused(text).reason().to_string());
        }
    }
    let body = answer.body.map_err(|e| format!("read response: {e}"))?;
    parse_headers_response(&body, heights).map(Some)
}

/// The value a header service answers at `route`, over `get`.
async fn chaintracks_from<F, Fut>(
    base: &str,
    route: &str,
    get: F,
) -> Result<serde_json::Value, ServiceError>
where
    F: FnOnce(String) -> Fut,
    Fut: Future<Output = std::result::Result<Answer, Unsent>>,
{
    let answer = get(format!("{base}/{route}")).await.map_err(|e| match e {
        Unsent::Request(e) | Unsent::Fetch(e) => ServiceError::new(e),
    })?;
    if answer.status != 200 {
        let text = format!("header service HTTP {} for {route}", answer.status);
        return Err(answer.refused(text));
    }
    let body = answer.body.map_err(ServiceError::new)?;
    let value: serde_json::Value =
        serde_json::from_str(&body).map_err(|e| ServiceError::new(e.to_string()))?;
    if value["status"] != "success" {
        return Err(ServiceError::new("header service did not answer success"));
    }
    Ok(value["value"].clone())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MiningHeader {
    height: u32,
    time: u32,
    hash: String,
    previous_hash: String,
}

// SV node chainparams.cpp: main/test CSVHeight and GENESIS_ACTIVATION constants.
// https://github.com/bitcoin-sv/bitcoin-sv/blob/master/src/chainparams.cpp
fn network_heights(chain: &str) -> Result<(u32, u32), ServiceError> {
    match chain {
        "main" => Ok((620_538, 419_328)),
        "test" => Ok((1_344_302, 770_112)),
        _ => Err(ServiceError::new(
            "unsupported mining network; supply an explicit HeaderService tip",
        )),
    }
}

fn mining_header(value: serde_json::Value) -> Result<MiningHeader, ServiceError> {
    serde_json::from_value(value).map_err(|e| ServiceError::new(format!("mining header: {e}")))
}

/// The tip's height alone: one request, the tip's header.
async fn tip_height_from<F, Fut>(fetch: F) -> Result<Option<u32>, ServiceError>
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = Result<serde_json::Value, ServiceError>>,
{
    Ok(Some(
        mining_header(fetch("findChainTipHeaderHex".into()).await?)?.height,
    ))
}

async fn mining_tip_from<F, Fut>(
    fetch: F,
) -> Result<Option<bsv_middleware_core::ChainTip>, ServiceError>
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = Result<serde_json::Value, ServiceError>>,
{
    let tip = mining_header(fetch("findChainTipHeaderHex".into()).await?)?;
    let network = fetch("getChain".into()).await?;
    let (genesis_height, csv_height) = network_heights(
        network
            .as_str()
            .ok_or_else(|| ServiceError::new("missing network"))?,
    )?;
    let mut times = vec![tip.time];
    let mut height = tip.height;
    let mut parent = tip.previous_hash;
    // Follow this tip's actual ancestry, rather than mixing heights across a reorg.
    for _ in 0..10 {
        if height == 0 {
            break;
        }
        if parent.len() != 64 || !parent.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ServiceError::new("invalid parent hash"));
        }
        let header =
            mining_header(fetch(format!("findHeaderHexForBlockHash?hash={parent}")).await?)?;
        if header.height != height - 1 || !header.hash.eq_ignore_ascii_case(&parent) {
            return Err(ServiceError::new("inconsistent tip ancestry"));
        }
        times.push(header.time);
        height = header.height;
        parent = header.previous_hash;
    }
    times.sort_unstable();
    Ok(Some(
        bsv_middleware_core::ChainTip::new(tip.height, times[times.len() / 2])
            .with_genesis_height(genesis_height)
            .with_csv_height(csv_height),
    ))
}
/// The core's [`HeaderService`] over a ChainTracks-compatible base URL,
/// fetched with Workers `fetch`: `POST {base}/findHeaderHexForHeights` for the
/// heights of a payment, and `GET {base}/findHeaderHexForHeight?height={h}`,
/// a height at a time, where the service has no such route (404 or 405).
///
/// Built only through [`UrlHeaderService::resolve`], which is the 0.3.6
/// configuration gate: a value the gate refuses (see the module docs) is
/// `Err(NoHeaderService)`, so no unclassifiable URL ever becomes a service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlHeaderService {
    base_url: String,
    chain: bsv_middleware_core::ChainParams,
}

impl UrlHeaderService {
    /// The gate: a header service for `header_url`, or
    /// [`PaymentVerifyError::NoHeaderService`] for every shape of "no
    /// service" (`None`, blank, the `.invalid` placeholder in any spelling, no
    /// `http(s)://` scheme, a host the gate cannot classify).
    pub fn resolve(header_url: Option<&str>) -> std::result::Result<Self, PaymentVerifyError> {
        let base = resolve_header_service(header_url)?;
        Ok(Self {
            base_url: base.to_string(),
            chain: bsv_middleware_core::ChainParams::mainnet(),
        })
    }

    /// This service on another chain than mainnet: the parameters the
    /// payment check judges a payment's scripts under
    /// ([`HeaderService::chain_params`]).
    #[must_use]
    pub fn with_chain_params(mut self, chain: bsv_middleware_core::ChainParams) -> Self {
        self.chain = chain;
        self
    }

    /// The base URL SPV queries: trimmed, without trailing slashes.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    async fn mining_tip_through(
        &self,
        service: Option<&worker::Fetcher>,
    ) -> Result<Option<bsv_middleware_core::ChainTip>, ServiceError> {
        mining_tip_from(|route| async move {
            chaintracks_from(&self.base_url, &route, |url| get(service, url)).await
        })
        .await
    }

    async fn tip_height_through(
        &self,
        service: Option<&worker::Fetcher>,
    ) -> Result<Option<u32>, ServiceError> {
        tip_height_from(|route| async move {
            chaintracks_from(&self.base_url, &route, |url| get(service, url)).await
        })
        .await
    }

    async fn merkle_root_through(
        &self,
        service: Option<&worker::Fetcher>,
        height: u32,
    ) -> Result<Option<MerkleRoot>, ServiceError> {
        header_root_from(&self.base_url, height, |url| get(service, url))
            .await
            .map(|root| Some(MerkleRoot::new(root)))
            .map_err(ServiceError::new)
    }

    async fn merkle_roots_through(
        &self,
        service: Option<&worker::Fetcher>,
        heights: &[u32],
    ) -> Result<Option<HashMap<u32, MerkleRoot>>, ServiceError> {
        header_roots_from(&self.base_url, heights, |url, body| {
            post(service, url, body)
        })
        .await
        .map_err(ServiceError::new)
    }
}

impl HeaderService for UrlHeaderService {
    fn chain_params(&self) -> bsv_middleware_core::ChainParams {
        self.chain.clone()
    }

    async fn mining_tip(&self) -> Result<Option<bsv_middleware_core::ChainTip>, ServiceError> {
        self.mining_tip_through(None).await
    }

    /// One request, `GET {base}/findChainTipHeaderHex`: the tip's height
    /// alone, without the median time's further headers.
    async fn tip_height(&self) -> Result<Option<u32>, ServiceError> {
        self.tip_height_through(None).await
    }

    async fn merkle_root(
        &self,
        height: u32,
    ) -> std::result::Result<Option<MerkleRoot>, ServiceError> {
        self.merkle_root_through(None, height).await
    }

    /// One request, `POST {base}/findHeaderHexForHeights`, for at most the
    /// 1,000 heights that route takes; `Ok(None)` where the service has no
    /// such route.
    async fn merkle_roots(
        &self,
        heights: &[u32],
    ) -> Result<Option<HashMap<u32, MerkleRoot>>, ServiceError> {
        self.merkle_roots_through(None, heights).await
    }
}

/// The header service a host configures: a Worker bound by name, or a URL.
///
/// [`HostHeaderService::resolve`] takes the service binding where the host's
/// configuration declares it and the URL otherwise. Through a binding the
/// requests are those of [`UrlHeaderService`], the same paths and queries
/// from the bound Worker's root, and every answer is read by the same code;
/// a call through a service binding stays on the platform.
///
/// Pass it to [`verify_brc29_payment_verdict`], to
/// [`verify_brc29_payment_source_with_header_service`] for a byte source, or
/// to a door of the core that takes a [`HeaderService`].
#[derive(Debug, Clone)]
pub struct HostHeaderService {
    service: Option<worker::Fetcher>,
    /// The URL's service, or, through a binding, the same requests written
    /// on [`BOUND_SERVICE_BASE`].
    at: UrlHeaderService,
}

impl HostHeaderService {
    /// The header service `env` declares as the service binding `binding`
    /// (the name is the host's own choice), or the one at `header_url` where
    /// there is no service binding of that name. With the binding declared
    /// `header_url` is not read and no request goes to it. With neither,
    /// [`PaymentVerifyError::NoHeaderService`], as
    /// [`UrlHeaderService::resolve`] answers.
    pub fn resolve(
        env: &worker::Env,
        binding: &str,
        header_url: Option<&str>,
    ) -> std::result::Result<Self, PaymentVerifyError> {
        Self::choose(env.service(binding).ok(), header_url)
    }

    fn choose(
        service: Option<worker::Fetcher>,
        header_url: Option<&str>,
    ) -> std::result::Result<Self, PaymentVerifyError> {
        match service {
            Some(service) => Ok(Self::from(service)),
            None => Ok(Self {
                service: None,
                at: UrlHeaderService::resolve(header_url)?,
            }),
        }
    }

    /// This service on another chain than mainnet, as
    /// [`UrlHeaderService::with_chain_params`].
    #[must_use]
    pub fn with_chain_params(mut self, chain: bsv_middleware_core::ChainParams) -> Self {
        self.at = self.at.with_chain_params(chain);
        self
    }
}

/// The header service behind a service binding (`env.service(name)`).
impl From<worker::Fetcher> for HostHeaderService {
    fn from(service: worker::Fetcher) -> Self {
        Self {
            service: Some(service),
            at: UrlHeaderService {
                base_url: BOUND_SERVICE_BASE.to_string(),
                chain: bsv_middleware_core::ChainParams::mainnet(),
            },
        }
    }
}

impl HeaderService for HostHeaderService {
    fn chain_params(&self) -> bsv_middleware_core::ChainParams {
        self.at.chain_params()
    }

    async fn mining_tip(&self) -> Result<Option<bsv_middleware_core::ChainTip>, ServiceError> {
        self.at.mining_tip_through(self.service.as_ref()).await
    }

    async fn tip_height(&self) -> Result<Option<u32>, ServiceError> {
        self.at.tip_height_through(self.service.as_ref()).await
    }

    async fn merkle_root(&self, height: u32) -> Result<Option<MerkleRoot>, ServiceError> {
        self.at
            .merkle_root_through(self.service.as_ref(), height)
            .await
    }

    async fn merkle_roots(
        &self,
        heights: &[u32],
    ) -> Result<Option<HashMap<u32, MerkleRoot>>, ServiceError> {
        self.at
            .merkle_roots_through(self.service.as_ref(), heights)
            .await
    }
}

/// Logs through the Workers console on wasm32; a no-op under native tests.
fn warn_log(message: &str) {
    #[cfg(target_arch = "wasm32")]
    worker::console_warn!("{}", message);
    #[cfg(not(target_arch = "wasm32"))]
    let _ = message;
}

// ─── The 0.3 functions over the core ────────────────────────────────

/// Compute the P2PKH locking script (hex) the sender must have paid for a
/// BRC-29 payment to (`server_key`, `sender_identity_key`, prefix, suffix)
/// (`bsv_middleware_core::brc29::expected_locking_script`). A bare helper
/// with no verdict to answer in: either key that does not parse is
/// [`PaymentVerifyError::KeyDerivation`] here.
pub fn expected_brc29_locking_script(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
) -> std::result::Result<String, PaymentVerifyError> {
    Ok(bsv_middleware_core::expected_locking_script(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
    )?)
}

/// Verify that output `output_index` of the BEEF-encoded payment transaction
/// pays the server's BRC-29 derived key at least `required_satoshis`
/// (`bsv_middleware_core::brc29::verify_payment_output`, rendered through
/// [`accept_verdict`]): the output check alone, offline, no reader, no proof,
/// no header service. Bytes that are no BEEF, a BEEF without the named
/// output and a sender key that does not derive are payer-side
/// `Unverifiable` errors; a payment longer than [`DEFAULT_PAYMENT_BYTES_LIMIT`]
/// is [`UnverifiableReason::SizeNotJudged`] (413 [`ERR_PAYMENT_SIZE`]) before
/// it is parsed.
///
/// Call this AFTER nonce/quote verification and BEFORE `internalizeAction`.
/// Returns the actual satoshis carried by the output on success.
pub fn verify_brc29_payment_output(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    tx_bytes: &[u8],
    output_index: usize,
    required_satoshis: u64,
) -> std::result::Result<u64, PaymentVerifyError> {
    let verdict = bsv_middleware_core::verify_payment_output(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
        tx_bytes,
        output_index,
        required_satoshis,
    )?;
    note_not_judged(&verdict, sender_identity_key);
    accept_verdict(verdict)
}

/// The core's verdict on a payment through `service`
/// (`bsv_middleware_core::verify_brc29_payment`), for hosts that render the
/// words themselves instead of taking this adapter's [`accept_verdict`]
/// rendering. No word is accepted on the host's behalf: `Unverifiable` is
/// always a refusal (503-class when `reason.is_server_side()`, the quote
/// kept; 400-class otherwise). `None` is `NoHeaderService`.
#[allow(clippy::too_many_arguments)]
pub async fn verify_brc29_payment_verdict<H: HeaderService + ?Sized>(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    tx_bytes: &[u8],
    output_index: usize,
    required_satoshis: u64,
    service: Option<&H>,
) -> std::result::Result<PaymentVerdict, PaymentVerifyError> {
    let verdict = bsv_middleware_core::verify_brc29_payment(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
        tx_bytes,
        output_index,
        required_satoshis,
        service,
        None,
    )
    .await?;
    note_not_judged(&verdict, sender_identity_key);
    Ok(verdict)
}

/// [`verify_brc29_payment`] with the header lookup supplied by the caller
/// instead of a `header_url`: the reader, the output, the proof, then SPV
/// through `lookup`.
///
/// `lookup(height)` is your header service: `Ok(merkle_root_hex)` for the
/// block at `height` (compared case-insensitively; a different root is
/// [`PaymentVerifyError::RootMismatch`], fail-closed) or `Err(reason)` when it
/// cannot answer ([`PaymentVerifyError::Unverifiable`] with
/// `HeaderLookupFailed`, fail-closed as well: the payment is refused with
/// the reason, 503-class at the host, the quote kept). There is no
/// configuration gate here, since there is no URL to check; a lookup that
/// always errors refuses every proven payment, so a host with no header
/// service must opt out by name with
/// [`verify_brc29_payment_structural_only`] instead. For a service binding,
/// a cached header store, or a conformance runner
/// (`conformance/brc29-payment-vectors.json`) that answers from a fixture.
/// The closure names no chain and no tip: the payment is judged under
/// mainnet's activation heights, each spend at the latest activation they
/// know; a host on another chain implements [`HeaderService`] naming its
/// chain and calls [`verify_brc29_payment_verdict`].
#[allow(clippy::too_many_arguments)]
pub async fn verify_brc29_payment_with_header_lookup<F, Fut>(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    tx_bytes: &[u8],
    output_index: usize,
    required_satoshis: u64,
    lookup: F,
) -> std::result::Result<u64, PaymentVerifyError>
where
    F: Fn(u32) -> Fut,
    Fut: Future<Output = std::result::Result<String, String>>,
{
    let service = LookupFn(|height| {
        let answer = lookup(height);
        async move {
            answer
                .await
                .map(|root| Some(MerkleRoot::new(root)))
                .map_err(ServiceError::new)
        }
    });
    let verdict = verify_brc29_payment_verdict(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
        tx_bytes,
        output_index,
        required_satoshis,
        Some(&service),
    )
    .await?;
    accept_verdict(verdict)
}

/// Full pre-service payment verification: pays-us-correctly **and**
/// real-and-confirmable. Call this AFTER nonce/quote verification and BEFORE
/// `internalizeAction`; on `Ok` the payment is safe to internalize and serve,
/// on `Err` reject without serving (no funds accepted, so no refund is owed).
///
/// Runs, in order (the core's
/// [`verify_brc29_payment`](bsv_middleware_core::verify_brc29_payment)):
///   0. configuration gate: `header_url` must name a header service (below).
///   1. the bytes' own words, no header asked and no script run: the size;
///      the payment is Atomic BEEF; its structure is valid, the named
///      transaction the tip of its ancestry; that transaction's output
///      `output_index` pays the server's derived key at least
///      `required_satoshis` (script before amount); a proof is present;
///   2. every merkle root, lowest height first, matches the block header the
///      service answers;
///   3. the tip, only where it can move the spend's era or where a lock time
///      or a coin's depth needs it;
///   4. the scripts: every unproven transaction spends the parent outputs the
///      BEEF carries, under the node's standard word.
///
/// **`header_url` is required.** Pass the base URL of your own
/// ChainTracks-compatible header service (for example a ChainTracks deployment
/// you run). `None`, `Some("")`, [`DEFAULT_CHAINTRACKS_URL`], any `.invalid`
/// host (in any case, with or without a trailing dot), a value without an
/// `http(s)://` scheme, or a value whose host cannot be classified as a real
/// hostname (userinfo, percent-encoding, backslashes, whitespace) returns
/// [`PaymentVerifyError::NoHeaderService`] before any other check: fail-closed,
/// never a silent skip. Once a service is named, a lookup it cannot answer
/// (unreachable, HTTP error, unparseable answer, height not indexed) is
/// [`PaymentVerifyError::Unverifiable`] with a server-side reason:
/// fail-closed since 0.4.0, refused with the reason, for the host to answer
/// 503-class with the quote kept so the client retries once the service
/// answers; a root that differs from the header is
/// [`PaymentVerifyError::RootMismatch`]. Adopters with no header service opt
/// out of SPV by name with [`verify_brc29_payment_structural_only`].
#[allow(clippy::too_many_arguments)]
pub async fn verify_brc29_payment(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    tx_bytes: &[u8],
    output_index: usize,
    required_satoshis: u64,
    header_url: Option<&str>,
) -> std::result::Result<u64, PaymentVerifyError> {
    verify_brc29_payment_verified(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
        tx_bytes,
        output_index,
        required_satoshis,
        header_url,
    )
    .await
    .map(|verified| verified.satoshis)
}

/// [`verify_brc29_payment`] with the subject's txid beside the amount
/// ([`VerifiedPayment`]): the txid the reader hashed while the bytes passed,
/// so a host records and internalizes without parsing the BEEF a second
/// time. Same arguments, same gate, same refusals.
#[allow(clippy::too_many_arguments)]
pub async fn verify_brc29_payment_verified(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    tx_bytes: &[u8],
    output_index: usize,
    required_satoshis: u64,
    header_url: Option<&str>,
) -> std::result::Result<VerifiedPayment, PaymentVerifyError> {
    // 0. No header service, no verdict: the gate classifies the URL, and the
    //    core refuses `None` before any other work, so a misconfigured
    //    deployment never looks like one that verifies.
    let service = UrlHeaderService::resolve(header_url).ok();
    match bsv_middleware_core::verify_brc29_payment_verified(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
        tx_bytes,
        output_index,
        required_satoshis,
        service.as_ref(),
        None,
    )
    .await?
    {
        Ok(verified) => Ok(verified),
        // The core's refusal side never carries `Verified`; `accept_verdict`
        // renders the five refusal words.
        Err(word) => {
            note_not_judged(&word, sender_identity_key);
            Err(accept_verdict(word).expect_err("the core's refusal side never carries Verified"))
        }
    }
}

/// Full slice verification with an optional work limit per unproven input.
/// Read the host var once with [`crate::env::payment_work_limit`] and pass it here.
/// Every script's run is held to [`DEFAULT_STACK_MEMORY_LIMIT`];
/// a host names another with [`verify_brc29_payment_budgeted_with_memory_limit`].
/// A payment longer than [`DEFAULT_PAYMENT_BYTES_LIMIT`] is refused before
/// any reader is built ([`verify_brc29_payment_budgeted_with_limits`]).
#[allow(clippy::too_many_arguments)]
pub async fn verify_brc29_payment_budgeted(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    tx_bytes: &[u8],
    output_index: usize,
    required_satoshis: u64,
    header_url: Option<&str>,
    work_limit: Option<u64>,
) -> std::result::Result<VerifiedPayment, PaymentVerifyError> {
    verify_brc29_payment_budgeted_with_limits(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
        tx_bytes,
        output_index,
        required_satoshis,
        header_url,
        work_limit,
        None,
        None,
    )
    .await
}

/// Full source verification, including multipart base64 decoded in bounded chunks.
/// Every script's run is held to [`DEFAULT_STACK_MEMORY_LIMIT`],
/// and the source is read no further than [`DEFAULT_PAYMENT_BYTES_LIMIT`]
/// plus one byte ([`verify_brc29_payment_source_with_limits`]).
#[allow(clippy::too_many_arguments)]
pub async fn verify_brc29_payment_source<S: bsv_middleware_core::AsyncByteSource>(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    source: &mut S,
    output_index: usize,
    required_satoshis: u64,
    header_url: Option<&str>,
    work_limit: Option<u64>,
) -> std::result::Result<VerifiedPayment, PaymentVerifyError> {
    verify_brc29_payment_source_with_memory_limit(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
        source,
        output_index,
        required_satoshis,
        header_url,
        work_limit,
        None,
    )
    .await
}

/// [`verify_brc29_payment_budgeted`] with the memory budget named
/// by the host, for a host that needs another figure: `Some(n)` holds every
/// script's run to `n` bytes, whatever the payment's length; `None` means
/// [`DEFAULT_STACK_MEMORY_LIMIT`]. A spend declined under the budget is
/// [`PaymentVerifyError::Unverifiable`] with
/// [`UnverifiableReason::MemoryNotJudged`]: not judged at this host's bound,
/// answered 422 [`ERR_PAYMENT_MEMORY`]
/// ([`PaymentVerifyError::memory_decline_body`]). A work-limit decline is
/// [`UnverifiableReason::WorkNotJudged`]: not judged at this host's bound,
/// answered 422 [`ERR_PAYMENT_WORK`] ([`PaymentVerifyError::response_class`]).
/// A figure named on an earlier line covers more on this one: a host measures
/// its own payments again before it keeps one.
#[allow(clippy::too_many_arguments)]
pub async fn verify_brc29_payment_budgeted_with_memory_limit(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    tx_bytes: &[u8],
    output_index: usize,
    required_satoshis: u64,
    header_url: Option<&str>,
    work_limit: Option<u64>,
    memory_limit: Option<usize>,
) -> std::result::Result<VerifiedPayment, PaymentVerifyError> {
    verify_brc29_payment_budgeted_with_limits(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
        tx_bytes,
        output_index,
        required_satoshis,
        header_url,
        work_limit,
        memory_limit,
        None,
    )
    .await
}

/// [`verify_brc29_payment_budgeted_with_memory_limit`] with the most this
/// door reads of a payment named by the host as well, for a host that
/// needs another figure: `Some(n)` reads at most `n` bytes of the payment;
/// `None` means [`DEFAULT_PAYMENT_BYTES_LIMIT`]. The slice's length is
/// known: a longer payment is [`PaymentVerifyError::Unverifiable`] with
/// [`UnverifiableReason::SizeNotJudged`] (its `size` the slice's length)
/// before any reader is built, answered 413 [`ERR_PAYMENT_SIZE`]
/// ([`PaymentVerifyError::size_decline_body`]), one `payment.not_judged`
/// line logged. A misconfigured `header_url` is still `NoHeaderService`
/// first. `memory_limit` is the budget for a script's run, as in
/// [`verify_brc29_payment_budgeted_with_memory_limit`].
/// The memory budget covers a script's instructions and a signature check's
/// copies of the script, so a host that names a larger payment size names a
/// `memory_limit` with it.
#[allow(clippy::too_many_arguments)]
pub async fn verify_brc29_payment_budgeted_with_limits(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    tx_bytes: &[u8],
    output_index: usize,
    required_satoshis: u64,
    header_url: Option<&str>,
    work_limit: Option<u64>,
    memory_limit: Option<usize>,
    payment_bytes_limit: Option<usize>,
) -> std::result::Result<VerifiedPayment, PaymentVerifyError> {
    let budget = payment_bytes_limit.unwrap_or(DEFAULT_PAYMENT_BYTES_LIMIT);
    if tx_bytes.len() > budget && UrlHeaderService::resolve(header_url).is_ok() {
        let word = PaymentVerdict::Unverifiable {
            reason: UnverifiableReason::SizeNotJudged {
                size: Some(tx_bytes.len() as u64),
                budget: budget as u64,
            },
        };
        note_not_judged(&word, sender_identity_key);
        return Err(accept_verdict(word).expect_err("a size decline is a refusal"));
    }
    verify_brc29_payment_source_with_limits(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
        &mut bsv_middleware_core::SliceSource::new(tx_bytes),
        output_index,
        required_satoshis,
        header_url,
        work_limit,
        memory_limit,
        Some(budget),
    )
    .await
}

/// [`verify_brc29_payment_source`] with the memory budget named by
/// the host; `None` means [`DEFAULT_STACK_MEMORY_LIMIT`] (see
/// [`verify_brc29_payment_budgeted_with_memory_limit`]).
#[allow(clippy::too_many_arguments)]
pub async fn verify_brc29_payment_source_with_memory_limit<
    S: bsv_middleware_core::AsyncByteSource,
>(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    source: &mut S,
    output_index: usize,
    required_satoshis: u64,
    header_url: Option<&str>,
    work_limit: Option<u64>,
    memory_limit: Option<usize>,
) -> std::result::Result<VerifiedPayment, PaymentVerifyError> {
    verify_brc29_payment_source_with_limits(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
        source,
        output_index,
        required_satoshis,
        header_url,
        work_limit,
        memory_limit,
        None,
    )
    .await
}

/// [`verify_brc29_payment_source_with_memory_limit`] with the most this door
/// reads of a payment named by the host as well: `Some(n)` reads at most `n`
/// bytes of the payment; `None` means [`DEFAULT_PAYMENT_BYTES_LIMIT`]. The
/// source is read no further than the figure plus one byte, counted as the
/// bytes are pulled; a longer payment is
/// [`PaymentVerifyError::Unverifiable`] with
/// [`UnverifiableReason::SizeNotJudged`] (`size` absent: the door read no
/// further) before any transaction is parsed, answered 413
/// [`ERR_PAYMENT_SIZE`] ([`PaymentVerifyError::size_decline_body`]), one
/// `payment.not_judged` line logged. For the multipart transport the source
/// is the payment part alone ([`PaymentPart::transaction`](crate::middleware::multipart::PaymentPart::transaction)):
/// the request's other parts keep whatever the host allows.
/// The memory budget covers a script's instructions and a signature check's
/// copies of the script, so a host that names a larger payment size names a
/// `memory_limit` with it.
#[allow(clippy::too_many_arguments)]
pub async fn verify_brc29_payment_source_with_limits<S: bsv_middleware_core::AsyncByteSource>(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    source: &mut S,
    output_index: usize,
    required_satoshis: u64,
    header_url: Option<&str>,
    work_limit: Option<u64>,
    memory_limit: Option<usize>,
    payment_bytes_limit: Option<usize>,
) -> std::result::Result<VerifiedPayment, PaymentVerifyError> {
    let service = UrlHeaderService::resolve(header_url).ok();
    verify_brc29_payment_source_with_header_service(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
        source,
        output_index,
        required_satoshis,
        service.as_ref(),
        work_limit,
        memory_limit,
        payment_bytes_limit,
    )
    .await
}

/// [`verify_brc29_payment_source_with_limits`] through a header service the
/// host passes, in place of a `header_url`: a [`HostHeaderService`], a
/// [`UrlHeaderService`] on another chain, or the host's own
/// [`HeaderService`]. The other arguments, the answer and the refusals are
/// the same; `None` is [`PaymentVerifyError::NoHeaderService`] before a byte
/// of the source is read. The byte-source functions that take a `header_url`
/// call this one.
#[allow(clippy::too_many_arguments)]
pub async fn verify_brc29_payment_source_with_header_service<
    S: bsv_middleware_core::AsyncByteSource,
    H: HeaderService + ?Sized,
>(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    source: &mut S,
    output_index: usize,
    required_satoshis: u64,
    service: Option<&H>,
    work_limit: Option<u64>,
    memory_limit: Option<usize>,
    payment_bytes_limit: Option<usize>,
) -> std::result::Result<VerifiedPayment, PaymentVerifyError> {
    match bsv_middleware_core::verify_brc29_payment_stream_with_limits(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
        source,
        output_index,
        required_satoshis,
        service,
        work_limit,
        memory_limit,
        payment_bytes_limit,
    )
    .await?
    {
        Ok(verified) => Ok(verified),
        Err(word) => {
            note_not_judged(&word, sender_identity_key);
            Err(accept_verdict(word).expect_err("refusal never carries Verified"))
        }
    }
}

/// [`verify_brc29_payment`] **without SPV**: the BEEF's structure by the
/// streaming reader (no script is run), the output, the proof's presence;
/// the merkle roots in the proof are NOT checked against block headers.
///
/// **Opt-in, by name, for adopters that have no header service.** Prefer
/// [`verify_brc29_payment`] with your own header service: a structurally
/// valid BEEF only proves its merkle paths compute *some* root, so a forged
/// parent transaction with a made-up proof passes this function and is caught
/// only by whatever your broadcast or internalize step does later. Callers
/// that serve before those steps are exposed to that forgery.
///
/// This is the ONE function in this crate that answers `Ok` with merkle
/// roots unchecked, and only because the caller named it: the core answers
/// the skip as `Unverifiable` with
/// [`UnverifiableReason::RootsUnchecked`] so it stays visible in the word,
/// and this function (not [`accept_verdict`], which refuses that word) serves
/// it with a warning logged. Every other word is [`accept_verdict`]'s
/// same-named `Err`: invalid bytes, a wrong or short output and a missing
/// proof are refused here as well, and a payment longer than
/// [`DEFAULT_PAYMENT_BYTES_LIMIT`] is [`UnverifiableReason::SizeNotJudged`]
/// (413 [`ERR_PAYMENT_SIZE`]) before any reader is built.
pub fn verify_brc29_payment_structural_only(
    server_key: &str,
    sender_identity_key: &str,
    derivation_prefix: &str,
    derivation_suffix: &str,
    tx_bytes: &[u8],
    output_index: usize,
    required_satoshis: u64,
) -> std::result::Result<u64, PaymentVerifyError> {
    match bsv_middleware_core::verify_brc29_payment_structural_only(
        server_key,
        sender_identity_key,
        derivation_prefix,
        derivation_suffix,
        tx_bytes,
        output_index,
        required_satoshis,
    )? {
        verdict if verdict.is_size_decline() => {
            note_not_judged(&verdict, sender_identity_key);
            accept_verdict(verdict)
        }
        // The skip the caller asked for by name: served, and said so.
        PaymentVerdict::Unverifiable {
            reason: UnverifiableReason::RootsUnchecked { satoshis, roots },
        } => {
            warn_log(&format!(
                "[payment_verify] structural-only (named opt-out): serving {} satoshis with {} merkle root(s) unchecked",
                satoshis, roots
            ));
            Ok(satoshis)
        }
        verdict => accept_verdict(verdict),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bsv_middleware_core::BRC29_PROTOCOL_ID;
    use bsv_sdk::primitives::hash::hash160;
    use bsv_sdk::primitives::{PrivateKey, PublicKey};
    use bsv_sdk::script::{LockingScript, UnlockingScript};
    use bsv_sdk::transaction::{
        Beef, MerklePath, MerklePathLeaf, Transaction, TransactionInput, TransactionOutput,
    };
    use bsv_sdk::wallet::{Counterparty, GetPublicKeyArgs, ProtoWallet, Protocol, SecurityLevel};
    use std::cell::RefCell;

    const SERVER_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000001";
    const SENDER_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000002";

    /// A real-looking (non-`.invalid`) base URL for tests that must never
    /// reach the network: they fail before SPV, or inject their lookup.
    const HEADERS_URL: &str = "https://headers.example";

    /// Block height of the one-leaf proof in [`beef_with_proven_payment`].
    const PROOF_HEIGHT: u32 = 850_000;
    const OP_TRUE: &[u8] = &[0x51];

    fn sender_identity() -> String {
        let sender_priv = PrivateKey::from_hex(SENDER_KEY).unwrap();
        ProtoWallet::new(Some(sender_priv)).identity_key().to_hex()
    }

    fn payment_tx(script_hex: &str, satoshis: u64) -> Transaction {
        let mut tx = Transaction::new();
        tx.add_input(TransactionInput {
            source_txid: Some(bsv_sdk::Txid::from_hex(&"11".repeat(32)).unwrap()),
            source_output_index: 0,
            ..Default::default()
        })
        .unwrap();
        tx.add_output(TransactionOutput {
            satoshis: Some(satoshis),
            locking_script: LockingScript::from_hex(script_hex).unwrap(),
            change: false,
        })
        .unwrap();
        tx
    }

    /// A BEEF holding ONE transaction that spends an output this BEEF does not
    /// carry and pays `satoshis` to `script_hex`. `from_beef` resolves it (the
    /// output is readable), while the reader refuses it (its input names an
    /// element the BEEF does not carry).
    fn beef_with_unproven_payment(script_hex: &str, satoshis: u64) -> Vec<u8> {
        let mut beef = Beef::new();
        let tx = payment_tx(script_hex, satoshis);
        beef.merge_transaction(tx.clone());
        named(&tx, &beef.to_binary().unwrap())
    }

    /// `beef` as Atomic BEEF naming `subject`.
    fn named(subject: &Transaction, beef: &[u8]) -> Vec<u8> {
        let mut v = bsv_sdk::transaction::ATOMIC_BEEF.to_le_bytes().to_vec();
        v.extend_from_slice(&bsv_sdk::primitives::sha256d(&subject.to_binary()));
        v.extend_from_slice(beef);
        v
    }

    /// A BEEF holding ONE transaction proven by a one-leaf BUMP at
    /// `PROOF_HEIGHT` (a block of one transaction, whose merkle root IS the
    /// txid), paying `satoshis` to `script_hex`. The reader accepts it and
    /// reports exactly one root, so SPV can be driven by an injected lookup.
    /// Returns the bytes and the txid (= the root the lookup must answer).
    fn beef_with_proven_payment(script_hex: &str, satoshis: u64) -> (Vec<u8>, String) {
        let tx = payment_tx(script_hex, satoshis);
        let txid = tx.txid();
        let bump =
            MerklePath::new(PROOF_HEIGHT, vec![vec![MerklePathLeaf::new_txid(0, txid)]]).unwrap();
        let mut beef = Beef::new();
        beef.merge_bump(bump);
        beef.merge_transaction(tx.clone());
        (named(&tx, &beef.to_binary().unwrap()), txid.to_string())
    }

    /// A transaction with no input paying `outputs` (satoshis, script bytes).
    fn rootless(outputs: &[(u64, Vec<u8>)]) -> Transaction {
        let mut tx = Transaction::new();
        for (satoshis, script) in outputs {
            tx.add_output(TransactionOutput::new(
                *satoshis,
                LockingScript::from_binary(script).unwrap(),
            ))
            .unwrap();
        }
        tx
    }

    /// A transaction spending `parent:0` with an EMPTY unlocking script.
    fn spending(parent: &Transaction, outputs: &[(u64, Vec<u8>)]) -> Transaction {
        let mut tx = rootless(outputs);
        let mut input = TransactionInput::new(parent.txid(), 0);
        input.unlocking_script = Some(UnlockingScript::new());
        tx.inputs_mut().push(input);
        tx
    }

    /// A BEEF of `txs` in order, the first proven at `PROOF_HEIGHT` when
    /// `proven`; the bytes and the first txid (the root).
    fn beef_of(txs: &[&Transaction], proven: bool) -> (Vec<u8>, String) {
        let mut beef = Beef::new();
        let root = txs[0].txid();
        let bump = proven.then(|| {
            beef.merge_bump(
                MerklePath::new(PROOF_HEIGHT, vec![vec![MerklePathLeaf::new_txid(0, root)]])
                    .unwrap(),
            )
        });
        for (i, tx) in txs.iter().enumerate() {
            beef.merge_raw_tx(tx.to_binary(), bump.filter(|_| i == 0))
                .unwrap();
        }
        let subject = txs[txs.len() - 1];
        (named(subject, &beef.to_binary().unwrap()), root.to_string())
    }

    fn p2pkh(hash: &[u8; 20]) -> Vec<u8> {
        let mut s = vec![0x76, 0xa9, 0x14];
        s.extend_from_slice(hash);
        s.extend_from_slice(&[0x88, 0xac]);
        s
    }

    fn our_script() -> String {
        expected_brc29_locking_script(SERVER_KEY, &sender_identity(), "prefix", "suffix").unwrap()
    }

    /// The full verification of `beef` with the header service replaced by
    /// `answer` (the same answer at every height); also returns the heights
    /// the lookup was asked for.
    async fn verify_with(
        beef: &[u8],
        answer: std::result::Result<String, String>,
    ) -> (std::result::Result<u64, PaymentVerifyError>, Vec<u32>) {
        let asked = RefCell::new(Vec::new());
        let result = verify_brc29_payment_with_header_lookup(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            beef,
            0,
            1000,
            |height| {
                asked.borrow_mut().push(height);
                let answer = answer.clone();
                async move { answer }
            },
        )
        .await;
        (result, asked.into_inner())
    }

    /// The full verification of a correct, proven 1000-sat payment.
    async fn verify_proven_with(
        answer: std::result::Result<String, String>,
    ) -> (std::result::Result<u64, PaymentVerifyError>, Vec<u32>) {
        let (beef, _) = beef_with_proven_payment(&our_script(), 1000);
        verify_with(&beef, answer).await
    }

    fn reason_of(err: &PaymentVerifyError) -> &UnverifiableReason {
        match err {
            PaymentVerifyError::Unverifiable { reason } => reason,
            other => panic!("expected Unverifiable, got {other:?}"),
        }
    }

    /// The script the SENDER computes (their wallet, for_self=false toward the
    /// server) must equal the script the SERVER expects (for_self=true).
    #[test]
    fn test_sender_and_server_derive_same_script() {
        let server_priv = PrivateKey::from_hex(SERVER_KEY).unwrap();
        let server_identity = ProtoWallet::new(Some(server_priv)).identity_key().to_hex();

        let prefix = "dGVzdC1wcmVmaXg=";
        let suffix = "dGVzdC1zdWZmaXg=";

        // Sender-side derivation of the server's receiving key
        let sender_wallet = ProtoWallet::new(Some(PrivateKey::from_hex(SENDER_KEY).unwrap()));
        let derived = sender_wallet
            .get_public_key(GetPublicKeyArgs {
                identity_key: false,
                protocol_id: Some(Protocol::new(
                    SecurityLevel::Counterparty,
                    BRC29_PROTOCOL_ID,
                )),
                key_id: Some(format!("{} {}", prefix, suffix)),
                counterparty: Some(Counterparty::Other(
                    PublicKey::from_hex(&server_identity).unwrap(),
                )),
                for_self: Some(false),
                privileged: None,
                privileged_reason: None,
                seek_permission: None,
            })
            .unwrap();
        let pkh = hash160(&hex::decode(&derived.public_key).unwrap());
        let sender_script = format!("76a914{}88ac", hex::encode(pkh));

        // Server-side expectation
        let server_script =
            expected_brc29_locking_script(SERVER_KEY, &sender_identity(), prefix, suffix).unwrap();

        assert_eq!(sender_script, server_script);
    }

    #[test]
    fn test_different_nonce_changes_script() {
        let a = expected_brc29_locking_script(SERVER_KEY, &sender_identity(), "prefixA", "suffix")
            .unwrap();
        let b = expected_brc29_locking_script(SERVER_KEY, &sender_identity(), "prefixB", "suffix")
            .unwrap();
        assert_ne!(
            a, b,
            "different derivation prefixes must produce different scripts"
        );
    }

    #[test]
    fn test_different_server_changes_script() {
        let a = expected_brc29_locking_script(SERVER_KEY, &sender_identity(), "prefix", "suffix")
            .unwrap();
        let b = expected_brc29_locking_script(SENDER_KEY, &sender_identity(), "prefix", "suffix")
            .unwrap();
        assert_ne!(a, b, "different server keys must produce different scripts");
    }

    /// The bare helper reports either key as `KeyDerivation`; through the
    /// verifiers the server's key stays `KeyDerivation` (the host's 500) and
    /// the sender's is a payer-side `Unverifiable` (400).
    #[test]
    fn test_invalid_keys_are_key_derivation_errors_and_the_verifier_splits_the_sides() {
        let bad_server =
            expected_brc29_locking_script("zz", &sender_identity(), "prefix", "suffix")
                .unwrap_err();
        assert!(matches!(bad_server, PaymentVerifyError::KeyDerivation(_)));
        let bad_sender =
            expected_brc29_locking_script(SERVER_KEY, "not-a-pubkey", "prefix", "suffix")
                .unwrap_err();
        assert!(matches!(bad_sender, PaymentVerifyError::KeyDerivation(_)));

        let (beef, _) = beef_with_proven_payment(&our_script(), 1000);
        let err = verify_brc29_payment_output(
            "zz",
            &sender_identity(),
            "prefix",
            "suffix",
            &beef,
            0,
            1000,
        )
        .unwrap_err();
        assert!(matches!(err, PaymentVerifyError::KeyDerivation(_)), "{err}");
        assert!(
            !err.is_server_side(),
            "a misconfiguration, not a transient 503"
        );
        let err = verify_brc29_payment_output(
            SERVER_KEY,
            "not-a-pubkey",
            "prefix",
            "suffix",
            &beef,
            0,
            1000,
        )
        .unwrap_err();
        assert!(
            matches!(reason_of(&err), UnverifiableReason::KeyDerivation(_)),
            "{err}"
        );
        assert!(!err.is_server_side());
    }

    /// Bytes that are no BEEF are the payer's `MalformedTransaction` through
    /// the output check: never a fault, never server-side.
    #[test]
    fn test_bad_tx_bytes_are_a_payer_side_refusal() {
        let err = verify_brc29_payment_output(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            &[0u8; 16],
            0,
            1000,
        )
        .unwrap_err();
        assert!(
            matches!(reason_of(&err), UnverifiableReason::MalformedTransaction(_)),
            "{err}"
        );
        assert!(!err.is_server_side());
    }

    #[test]
    fn test_output_check_accepts_exact_and_over_payment() {
        let script = our_script();
        for paid in [1000u64, 1001, 50_000] {
            let beef = beef_with_unproven_payment(&script, paid);
            let sats = verify_brc29_payment_output(
                SERVER_KEY,
                &sender_identity(),
                "prefix",
                "suffix",
                &beef,
                0,
                1000,
            )
            .unwrap();
            assert_eq!(sats, paid);
        }
    }

    #[test]
    fn test_underpaid_output_rejected() {
        let beef = beef_with_unproven_payment(&our_script(), 999);
        let err = verify_brc29_payment_output(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            &beef,
            0,
            1000,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            PaymentVerifyError::Underpaid {
                satoshis: 999,
                required: 1000
            }
        ));
    }

    #[test]
    fn test_output_for_another_nonce_or_server_rejected() {
        let other_nonce =
            expected_brc29_locking_script(SERVER_KEY, &sender_identity(), "stale", "suffix")
                .unwrap();
        let beef = beef_with_unproven_payment(&other_nonce, 5000);
        let err = verify_brc29_payment_output(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            &beef,
            0,
            1000,
        )
        .unwrap_err();
        assert!(matches!(err, PaymentVerifyError::WrongScript { .. }));

        let other_server =
            expected_brc29_locking_script(SENDER_KEY, &sender_identity(), "prefix", "suffix")
                .unwrap();
        let beef = beef_with_unproven_payment(&other_server, 5000);
        let err = verify_brc29_payment_output(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            &beef,
            0,
            1000,
        )
        .unwrap_err();
        assert!(matches!(err, PaymentVerifyError::WrongScript { .. }));
    }

    /// No output at the named index is the payer's `OutputMissing`.
    #[test]
    fn test_missing_output_index_is_payer_side() {
        let beef = beef_with_unproven_payment(&our_script(), 1000);
        let err = verify_brc29_payment_output(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            &beef,
            3,
            1000,
        )
        .unwrap_err();
        assert_eq!(
            *reason_of(&err),
            UnverifiableReason::OutputMissing {
                output_index: 3,
                output_count: 1
            }
        );
    }

    /// The full check: a transaction that pays us correctly but whose BEEF
    /// does not carry the parent its input names is refused by the reader
    /// as invalid bytes (`InputNamesNoElement`, naming the absent
    /// transaction), never reaching the header service, so a bare,
    /// unconfirmable payment cannot buy service. The payer's side.
    #[tokio::test]
    async fn test_unproven_beef_fails_full_verification() {
        let beef = beef_with_unproven_payment(&our_script(), 1000);
        let (err, asked) = verify_with(&beef, Ok("00".repeat(32))).await;
        let err = err.unwrap_err();
        match reason_of(&err) {
            UnverifiableReason::InvalidBeef { kind, reason, .. } => {
                assert_eq!(kind, "InputNamesNoElement");
                assert!(reason.contains(&"11".repeat(32)), "{reason}");
            }
            other => panic!("expected InvalidBeef, got {other:?}"),
        }
        assert!(!err.is_server_side());
        assert!(err.to_string().contains(&"11".repeat(32)), "{err}");
        assert!(asked.is_empty());
    }

    /// Garbage bytes are refused by the reader at offset 0 without a lookup.
    #[tokio::test]
    async fn test_full_verification_bad_bytes_rejected_offline() {
        let err = verify_brc29_payment(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            &[0u8; 16],
            0,
            1000,
            Some(HEADERS_URL),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                reason_of(&err),
                UnverifiableReason::InvalidBeef { offset: 0, kind, .. } if kind == "BadVersion"
            ),
            "{err}"
        );
    }

    /// Canonical 0.6.0 reading refuses a non-canonical BUMP count as the
    /// payer's signed 400 and preserves the reason's Display, with no lookup.
    #[tokio::test]
    async fn test_non_canonical_varint_is_payer_side_400_with_reason_display() {
        let parent = spending(&rootless(&[(1, vec![0x52])]), &[(1000, OP_TRUE.to_vec())]);
        let subject = spending(&parent, &[(1000, hex::decode(our_script()).unwrap())]);
        let (mut beef, root) = beef_of(&[&parent, &subject], true);
        let (ok, _) = verify_with(&beef, Ok(root.clone())).await;
        assert_eq!(ok.unwrap(), 1000);
        assert_eq!(beef[40], 1);
        beef.splice(40..41, [0xfd, 1, 0]);
        let (err, asked) = verify_with(&beef, Ok(root)).await;
        let err = err.unwrap_err();
        let reason = reason_of(&err);
        assert_eq!(
            *reason,
            UnverifiableReason::InvalidBeef {
                offset: 40,
                kind: "BadVarint".into(),
                reason: "invalid BEEF at byte 40: BadVarint".into(),
            }
        );
        assert!(!err.is_server_side());
        assert_eq!(err.response_class(), (400, "ERR_PAYMENT_INVALID"));
        assert!(err.to_string().contains(&reason.to_string()));
        assert!(asked.is_empty());
    }

    /// The scripts run: a payment spending a proven parent locked to a key,
    /// with no signature, is `SpendRefused`, answered once the proof's root,
    /// whose height the script's era rests on, is checked.
    #[tokio::test]
    async fn test_unsigned_spend_is_refused_by_the_reader() {
        let parent = spending(&rootless(&[(1, vec![0x52])]), &[(1000, p2pkh(&[7u8; 20]))]);
        let subject = spending(&parent, &[(1000, hex::decode(our_script()).unwrap())]);
        let (beef, root) = beef_of(&[&parent, &subject], true);
        let (err, asked) = verify_with(&beef, Ok(root)).await;
        let err = err.unwrap_err();
        assert!(
            matches!(
                reason_of(&err),
                UnverifiableReason::SpendRefused { txid, input: Some(0), .. } if *txid == subject.id()
            ),
            "{err}"
        );
        assert!(!err.is_server_side());
        assert_eq!(asked, vec![PROOF_HEIGHT]);

        // Spendable (the parent is OP_TRUE): verified, one lookup.
        let parent = spending(&rootless(&[(1, vec![0x52])]), &[(1000, OP_TRUE.to_vec())]);
        let subject = spending(&parent, &[(1000, hex::decode(our_script()).unwrap())]);
        let (beef, root) = beef_of(&[&parent, &subject], true);
        let (ok, asked) = verify_with(&beef, Ok(root)).await;
        assert_eq!(ok.unwrap(), 1000);
        assert_eq!(asked, vec![PROOF_HEIGHT]);
    }

    /// No proof is the payer's (ruled 2026-10-09). An unproven transaction
    /// with no input is invalid bytes to the reader since bsv-rs 0.4.1
    /// (bsv-stack-lean #58): `InvalidBeef { kind: "NoInputs" }` at the
    /// transaction's leading byte (43: the Atomic prefix, the version, the two counts, the
    /// has-BUMP byte), the offset in the words, no lookup. 0.5.0 on 0.4.0
    /// refused the same bytes as the door's own `NoProof { txid: parent }`;
    /// that rule stays beneath the reader's in the core, and the word's
    /// class (the payer's, the txid in its words) is pinned in the
    /// `accept_verdict` table below.
    #[tokio::test]
    async fn test_no_proof_is_the_payers_side() {
        let parent = rootless(&[(1000, OP_TRUE.to_vec())]);
        let subject = spending(&parent, &[(1000, hex::decode(our_script()).unwrap())]);
        let (beef, _) = beef_of(&[&parent, &subject], false);
        let (err, asked) = verify_with(&beef, Ok("00".repeat(32))).await;
        let err = err.unwrap_err();
        assert_eq!(
            *reason_of(&err),
            UnverifiableReason::InvalidBeef {
                offset: 43,
                kind: "NoInputs".into(),
                reason: "invalid BEEF at byte 43: NoInputs".into()
            }
        );
        assert!(!err.is_server_side());
        let shown = err.to_string();
        assert!(
            shown.contains("offset 43") && shown.contains("NoInputs"),
            "{shown}"
        );
        assert!(asked.is_empty());
    }

    /// The witness of bsv-stack-lean #58 (the captain ran it on 0.4.0 and
    /// 0.4.1, 2026-10-09): a parent with no input beside a proven stranger
    /// whose BUMP is the only proof in the BEEF, the subject paying us out
    /// of that parent, the stranger's root the header's. Refused, never
    /// served, the payer's side, and the stranger's root is never asked of
    /// the header service. On 0.4.0 the core's tap refused it as `NoProof`
    /// naming the parent; on 0.4.1 the reader refuses it as `NoInputs` at
    /// the parent's leading byte, which is what this asserts.
    #[tokio::test]
    async fn witness_no_input_parent_beside_a_proven_stranger_is_refused() {
        let stranger = spending(&rootless(&[(1, vec![0x52])]), &[(1, vec![0x51])]);
        let parent = rootless(&[(1000, OP_TRUE.to_vec())]);
        let subject = spending(&parent, &[(1000, hex::decode(our_script()).unwrap())]);
        let (beef, root) = beef_of(&[&stranger, &parent, &subject], true);
        let (result, asked) = verify_with(&beef, Ok(root)).await;
        let err = result.unwrap_err();
        println!("witness (adapter): {err}");
        assert!(
            matches!(reason_of(&err), UnverifiableReason::InvalidBeef { kind, .. } if kind == "NoInputs"),
            "{err:?}"
        );
        assert!(!err.is_server_side(), "the payer's side");
        assert!(asked.is_empty(), "the stranger's root is never asked");
    }

    #[test]
    fn test_default_header_url_is_a_reserved_placeholder_and_is_refused() {
        assert!(DEFAULT_CHAINTRACKS_URL.ends_with(".invalid"));
        assert!(matches!(
            resolve_header_service(Some(DEFAULT_CHAINTRACKS_URL)),
            Err(PaymentVerifyError::NoHeaderService)
        ));
    }

    /// The configuration gate, as a table: every shape of "no header service"
    /// is `NoHeaderService` (never a lookup error, never a skip), including the
    /// placeholder spellings a URL parser would have decoded or rewritten
    /// into the placeholder after our comparison (the re-review's R1: a
    /// trailing-dot FQDN, a percent-encoded dot, a backslash before an `@`)
    /// and every host form the gate declines to classify; a real base URL
    /// comes back trimmed, without trailing slashes.
    #[test]
    fn test_resolve_header_service_table() {
        let refused: &[Option<&str>] = &[
            // nothing
            None,
            Some(""),
            Some("   "),
            Some("/"),
            // the placeholder, in every spelling
            Some(DEFAULT_CHAINTRACKS_URL),
            Some("https://chaintracks.invalid/"),
            Some("HTTPS://CHAINTRACKS.INVALID"),
            Some("http://CHAINTRACKS.INVALID:443/"),
            Some("HTTPS://Chaintracks.Invalid///"),
            Some("https://invalid"),
            Some("https://invalid."),
            // R1: trailing-dot FQDN, with and without a path
            Some("https://chaintracks.invalid."),
            Some("https://chaintracks.invalid./"),
            Some("https://chaintracks.invalid./v1"),
            Some("HTTPS://CHAINTRACKS.INVALID.:8443/"),
            Some("https://chaintracks.invalid.."),
            // R1: percent-encoding (a URL parser decodes it to the placeholder)
            Some("https://chaintracks%2Einvalid"),
            Some("https://chaintracks%2einvalid/"),
            Some("https://chaintracks.invalid%2F"),
            Some("https://%63haintracks.invalid"),
            // R1: backslash parser differential (WHATWG reads `\` as `/`,
            // so the fetch would have gone to the placeholder)
            Some("https://chaintracks.invalid\\@real.example"),
            Some("https://real.example\\@chaintracks.invalid"),
            Some("https://chaintracks.invalid\\real.example"),
            Some("https:\\\\chaintracks.invalid"),
            Some("https://headers.example\\v1"),
            // userinfo, on the placeholder and on a real host alike
            Some("https://user@chaintracks.invalid"),
            Some("https://user:pw@headers.invalid:8443/v1/"),
            Some("https://user:pw@CHAINTRACKS.invalid:8443/x"),
            Some("https://chaintracks.invalid@real.example"),
            Some("https://user:pw@headers.example"),
            Some("https://@headers.example"),
            Some("https://@"),
            // whitespace and control characters inside the value
            Some("https://chain tracks.invalid"),
            Some("https://chaintracks.invalid\t"),
            Some("https://chaintracks.invalid\n/"),
            Some("https://headers.example/v1 /x"),
            Some("https://headers.example\u{0}"),
            Some("https://headers\u{a0}.example"),
            Some("\0\u{ff}garbage"),
            // non-ASCII (an IDNA mapping could fold it onto the placeholder)
            Some("https://chaintracks\u{ff0e}invalid"),
            Some("https://h\u{e9}aders.example"),
            // no scheme, the wrong scheme, no host
            Some("headers.example"),
            Some("ftp://headers.example"),
            Some("https:/headers.example"),
            Some("https:///headers.example"),
            Some("https://"),
            Some("https://:443"),
            Some("https://[]"),
            Some("https://[::1"),
            Some("https://[::1]x"),
            Some("https://[zz::1]"),
            Some("https://[fe80::1%25eth0]"),
            // a port that is not a port
            Some("https://headers.example:"),
            Some("https://headers.example:abc"),
            Some("https://headers.example:+80"),
            Some("https://headers.example:99999"),
            Some("https://chaintracks.invalid:"),
            // labels that are not a hostname
            Some("https://-headers.example"),
            Some("https://headers-.example"),
            Some("https://headers..example"),
            Some("https://.headers.example"),
            Some("https://headers_svc.example"),
            Some("https://."),
        ];
        for url in refused {
            assert!(
                matches!(
                    resolve_header_service(*url),
                    Err(PaymentVerifyError::NoHeaderService)
                ),
                "{url:?} must be refused as NoHeaderService"
            );
        }

        let accepted = [
            ("https://headers.example", "https://headers.example"),
            ("https://headers.example/", "https://headers.example"),
            (
                "  https://headers.example/v1//  ",
                "https://headers.example/v1",
            ),
            ("HTTPS://Headers.Example", "HTTPS://Headers.Example"),
            ("https://headers.example.", "https://headers.example."),
            (
                "https://headers.example.:8443/v1",
                "https://headers.example.:8443/v1",
            ),
            ("http://127.0.0.1:8080", "http://127.0.0.1:8080"),
            ("http://localhost:3000/", "http://localhost:3000"),
            ("https://[::1]:8080/", "https://[::1]:8080"),
            ("https://[::ffff:10.0.0.1]", "https://[::ffff:10.0.0.1]"),
            ("https://invalid.example", "https://invalid.example"),
            (
                "https://chaintracks.invalid.example.com",
                "https://chaintracks.invalid.example.com",
            ),
            (
                "https://xn--hders-kva.example",
                "https://xn--hders-kva.example",
            ),
            (
                "https://headers.example/v1?x=1",
                "https://headers.example/v1?x=1",
            ),
        ];
        for (url, base) in accepted {
            assert_eq!(resolve_header_service(Some(url)).unwrap(), base, "{url:?}");
        }
    }

    /// The host classifier normalises BEFORE the gate compares: case,
    /// port, trailing dot, brackets and path all fold away, so every spelling
    /// of one host is one string, and the forms it will not classify are
    /// `None` rather than a guess.
    #[test]
    fn test_header_service_host_normalises_before_comparison() {
        let normalised = [
            ("https://chaintracks.invalid", "chaintracks.invalid"),
            ("HTTPS://CHAINTRACKS.INVALID.:8443/x", "chaintracks.invalid"),
            ("http://chaintracks.invalid./", "chaintracks.invalid"),
            ("https://Headers.Example.", "headers.example"),
            ("https://headers.example:443/v1", "headers.example"),
            ("https://[::1]:8080", "::1"),
            ("https://[FE80::1]", "fe80::1"),
            ("http://127.0.0.1", "127.0.0.1"),
            ("https://invalid.", "invalid"),
        ];
        for (url, host) in normalised {
            assert_eq!(header_service_host(url).as_deref(), Some(host), "{url:?}");
        }
        for url in [
            "https://chaintracks%2Einvalid",
            "https://chaintracks.invalid\\@real.example",
            "https://user@headers.example",
            "https://headers.example:",
            "https://headers..example",
            "https://headers.example..",
            "ftp://headers.example",
            "https://",
        ] {
            assert_eq!(header_service_host(url), None, "{url:?}");
        }
    }

    #[test]
    fn test_resource_decline_stays_payer_side_in_the_adapter() {
        for bound in ["work", "memory"] {
            let error = accept_verdict(PaymentVerdict::Unverifiable {
                reason: UnverifiableReason::SpendRefused {
                    offset: 42,
                    txid: "ab".into(),
                    input: Some(3),
                    why: format!("script declined under a {bound} resource bound"),
                },
            })
            .unwrap_err();
            assert!(matches!(error, PaymentVerifyError::Unverifiable { .. }));
            assert!(!error.is_server_side());
            let text = error.to_string();
            assert!(
                text.contains("input 3") && text.contains(bound) && text.contains("declined"),
                "{text}"
            );
            assert!(!text.contains("retry the same payment"), "{text}");
        }
    }

    /// A script this host declines work for under its work bound: the
    /// host's own "not judged", 422 `ERR_PAYMENT_WORK`, one `not_judged`
    /// line; never the payer's 400 `ERR_PAYMENT_INVALID`, never 5xx.
    #[test]
    fn test_a_work_decline_is_the_hosts_not_judged_never_invalid() {
        let reason = UnverifiableReason::WorkNotJudged {
            offset: 42,
            txid: "ab".repeat(32),
            input: Some(3),
            cause: "WorkBudgetExceeded { input: 3, budget: 10, work_done: 4 }".into(),
        };
        let error = accept_verdict(PaymentVerdict::Unverifiable {
            reason: reason.clone(),
        })
        .unwrap_err();
        assert_eq!(error.response_class(), (422, ERR_PAYMENT_WORK));
        assert_eq!(ERR_PAYMENT_WORK, "ERR_PAYMENT_WORK");
        assert!(!error.is_server_side() && !error.is_memory_decline());
        assert_eq!(
            not_judged_line(&reason, "02abc").unwrap(),
            format!(
                "payment.not_judged code=ERR_PAYMENT_WORK resource=Work txid={} input=3 payer=02abc",
                "ab".repeat(32)
            )
        );
        assert!(!error.to_string().to_lowercase().contains("invalid"));
    }

    fn memory_decline(resource: &str, input: Option<u32>) -> PaymentVerifyError {
        accept_verdict(PaymentVerdict::Unverifiable {
            reason: UnverifiableReason::MemoryNotJudged {
                offset: 42,
                txid: "ab".repeat(32),
                input,
                resource: resource.into(),
                budget: 1_000_000,
                attempted: 1_000_002,
            },
        })
        .unwrap_err()
    }

    /// A script this host declines memory for: 422 `ERR_PAYMENT_MEMORY`, the
    /// body's seven fields, a description with the way out and none of a bad
    /// transaction's words; never 5xx, never served.
    #[test]
    fn test_a_memory_decline_is_422_not_judged_with_its_body() {
        for resource in ["Stack", "AltStack", "ElementSize"] {
            let error = memory_decline(resource, Some(1));
            assert!(error.is_memory_decline() && !error.is_server_side());
            assert_eq!(error.response_class(), (422, "ERR_PAYMENT_MEMORY"));
            let body = error.memory_decline_body().unwrap();
            let description = body["description"].as_str().unwrap().to_string();
            assert_eq!(
                body,
                serde_json::json!({
                    "status": "error",
                    "code": "ERR_PAYMENT_MEMORY",
                    "description": description,
                    "resource": resource,
                    "budget": 1_000_000,
                    "txid": "ab".repeat(32),
                    "input": 1,
                })
            );
            assert_eq!(
                description,
                format!(
                    "Not judged: this host declined memory for the script of input 1 of transaction {t}, an unproven transaction in this payment's BEEF (the payment itself or one of its ancestors). This host's memory bound is 1000000 bytes for one script's run: a bound of this host, not a rule of the chain, and no verdict on the payment. Present this payment again once transaction {t} has its proof; do not pay a second time for it.",
                    t = "ab".repeat(32)
                )
            );
            let lower = format!("{description} {error}").to_lowercase();
            for word in [
                "invalid",
                "bad",
                "malformed",
                "rejected",
                "err_payment_invalid",
            ] {
                assert!(!lower.contains(word), "{word}: {lower}");
            }
        }
        // Every other refusal keeps no body and its answer.
        let refused = accept_verdict(PaymentVerdict::Unverifiable {
            reason: UnverifiableReason::SpendRefused {
                offset: 42,
                txid: "ab".into(),
                input: Some(3),
                why: "Script(\"false\")".into(),
            },
        })
        .unwrap_err();
        // The input not known: "a script of transaction", nothing else moves.
        assert_eq!(
            memory_decline("Stack", None).memory_decline_body().unwrap()["description"],
            format!(
                "Not judged: this host declined memory for a script of transaction {t}, an unproven transaction in this payment's BEEF (the payment itself or one of its ancestors). This host's memory bound is 1000000 bytes for one script's run: a bound of this host, not a rule of the chain, and no verdict on the payment. Present this payment again once transaction {t} has its proof; do not pay a second time for it.",
                t = "ab".repeat(32)
            )
        );
        assert!(!refused.is_memory_decline());
        assert_eq!(refused.memory_decline_body(), None);
        assert_eq!(refused.response_class(), (400, "ERR_PAYMENT_INVALID"));
    }

    /// The count: one line a decline, built here alone.
    #[test]
    fn test_the_not_judged_line_names_code_resource_txid_input_and_payer() {
        let PaymentVerifyError::Unverifiable { reason } = memory_decline("AltStack", Some(1))
        else {
            unreachable!()
        };
        assert_eq!(
            not_judged_line(&reason, "02abc").unwrap(),
            format!(
                "payment.not_judged code=ERR_PAYMENT_MEMORY resource=AltStack txid={} input=1 payer=02abc",
                "ab".repeat(32)
            )
        );
        assert_eq!(
            not_judged_line(&UnverifiableReason::NoProof { txid: "ab".into() }, "02abc"),
            None
        );
    }

    fn size_decline(size: Option<u64>) -> PaymentVerifyError {
        accept_verdict(PaymentVerdict::Unverifiable {
            reason: UnverifiableReason::SizeNotJudged {
                size,
                budget: DEFAULT_PAYMENT_BYTES_LIMIT as u64,
            },
        })
        .unwrap_err()
    }

    /// The door's own answer to a BEEF with no Atomic prefix whose
    /// transaction written last another entry spends: 400
    /// `ERR_SUBJECT_NOT_LAST`, its body, payer-side, never served.
    #[test]
    fn test_a_last_transaction_another_entry_spends_is_400_err_subject_not_last() {
        let error = PaymentVerifyError::Unverifiable {
            reason: UnverifiableReason::SubjectNotLast {
                last: "ab".into(),
                spent_by: "cd".into(),
            },
        };
        assert!(!error.is_server_side() && !error.is_size_decline() && !error.is_memory_decline());
        assert_eq!(error.response_class(), (400, ERR_SUBJECT_NOT_LAST));
        assert_eq!(error.size_decline_body(), None);
        assert_eq!(
            error.subject_not_last_body().unwrap(),
            serde_json::json!({
                "status": "error",
                "code": "ERR_SUBJECT_NOT_LAST",
                "description": "This door judges the transaction written last: write the payment last. The transaction written last is ab; cd, written before it, spends it.",
                "last": "ab",
                "spentBy": "cd",
            })
        );
        assert_eq!(size_decline(Some(614_401)).subject_not_last_body(), None);
    }

    /// The door's own answer to a BEEF with no Atomic prefix for which the
    /// reader cannot tell whether another entry spends the transaction
    /// written last: 400 `ERR_SUBJECT_NOT_DETERMINED`, its body, payer-side,
    /// never served.
    #[test]
    fn test_a_last_transaction_the_reader_cannot_judge_is_400_err_subject_not_determined() {
        let reason = UnverifiableReason::SubjectNotDetermined {
            last: "ab".into(),
            reason: "RepeatedLastEntry".into(),
        };
        let error = PaymentVerifyError::Unverifiable {
            reason: reason.clone(),
        };
        assert!(!error.is_server_side() && !error.is_size_decline() && !error.is_memory_decline());
        assert_eq!(error.response_class(), (400, ERR_SUBJECT_NOT_DETERMINED));
        assert_eq!(error.subject_not_last_body(), None);
        assert_eq!(
            reason.to_string(),
            "This door judges the transaction written last and cannot tell whether another entry of this BEEF spends it: ab, written last, is also written before it. Write each transaction once with the payment last, or name the payment with an Atomic prefix."
        );
    }

    /// A payment longer than this host reads: 413 `ERR_PAYMENT_SIZE`, the
    /// body's fields, the pinned sentence; never 5xx, never served; its log
    /// line; and a host's own match answers it with one arm before its
    /// catch-all, beside the memory arm.
    #[test]
    fn test_a_size_decline_is_413_not_judged_with_its_body() {
        let error = size_decline(Some(614_401));
        assert!(error.is_size_decline() && !error.is_memory_decline() && !error.is_server_side());
        assert_eq!(error.response_class(), (413, "ERR_PAYMENT_SIZE"));
        assert_eq!(error.memory_decline_body(), None);
        assert_eq!(
            error.size_decline_body().unwrap(),
            serde_json::json!({
                "status": "error",
                "code": "ERR_PAYMENT_SIZE",
                "description": "Not judged: this payment is 614401 bytes, and this host reads at most 614400 bytes of a payment: a bound of this host, not a rule of the chain, and no verdict on the payment. Present this payment again after the next block: if its size is unconfirmed ancestry, it will be smaller. Do not pay a second time for it.",
                "budget": 614_400,
                "size": 614_401,
            })
        );
        assert_eq!(
            size_decline(None).size_decline_body().unwrap(),
            serde_json::json!({
                "status": "error",
                "code": "ERR_PAYMENT_SIZE",
                "description": "Not judged: this payment is more than 614400 bytes, the most this host reads of a payment: a bound of this host, not a rule of the chain, and no verdict on the payment. Present this payment again after the next block: if its size is unconfirmed ancestry, it will be smaller. Do not pay a second time for it.",
                "budget": 614_400,
            })
        );
        let PaymentVerifyError::Unverifiable { reason } = &error else {
            unreachable!()
        };
        assert_eq!(
            not_judged_line(reason, "02abc").unwrap(),
            "payment.not_judged code=ERR_PAYMENT_SIZE resource=Size size=614401 budget=614400 payer=02abc"
        );
        let PaymentVerifyError::Unverifiable { reason } = size_decline(None) else {
            unreachable!()
        };
        assert_eq!(
            not_judged_line(&reason, "02abc").unwrap(),
            "payment.not_judged code=ERR_PAYMENT_SIZE resource=Size size=none budget=614400 payer=02abc"
        );
        // The host's own match: the size arm beside the memory arm, before
        // the catch-all.
        let host = |e: &PaymentVerifyError| match e {
            e if e.is_server_side() => (503, serde_json::Value::Null),
            e if e.is_memory_decline() => (422, e.memory_decline_body().unwrap()),
            e if e.is_size_decline() => (413, e.size_decline_body().unwrap()),
            _ => (400, serde_json::Value::Null),
        };
        assert_eq!(host(&error), (413, error.size_decline_body().unwrap()));
        assert_eq!(host(&memory_decline("Stack", Some(1))).0, 422);
        assert!(!memory_decline("Stack", Some(1)).is_size_decline());
        assert_eq!(memory_decline("Stack", Some(1)).size_decline_body(), None);
    }

    /// The one visible match, as a table: every core word lands on its 0.3
    /// result; `Verified` is the only `Ok`, and every `Unverifiable` is
    /// refused (fail-closed) as the same-named `Err` carrying the reason, so
    /// no host serves on a root that was not checked or a proof that is
    /// absent. `is_server_side` is true for the header lookup alone.
    #[test]
    fn test_accept_verdict_table() {
        assert_eq!(
            accept_verdict(PaymentVerdict::Verified { satoshis: 7 }).unwrap(),
            7
        );
        let refused = accept_verdict(PaymentVerdict::Unverifiable {
            reason: UnverifiableReason::HeaderLookupFailed {
                height: 9,
                reason: "HTTP 503".into(),
            },
        })
        .unwrap_err();
        assert!(
            refused.is_server_side(),
            "fail-closed, the server's side: {refused:?}"
        );
        let text = refused.to_string();
        assert!(
            text.contains("not verified")
                && text.contains("height 9")
                && text.contains("HTTP 503")
                && text.contains("retry the same payment"),
            "{text}"
        );
        let payer = accept_verdict(PaymentVerdict::Unverifiable {
            reason: UnverifiableReason::NoProof { txid: "ab".into() },
        })
        .unwrap_err();
        assert!(!payer.is_server_side(), "{payer:?}");
        assert!(payer.to_string().contains("ab"), "{payer}");
        let opted = accept_verdict(PaymentVerdict::Unverifiable {
            reason: UnverifiableReason::RootsUnchecked {
                satoshis: 5,
                roots: 1,
            },
        });
        assert!(
            opted.is_err(),
            "accept_verdict never serves the opt-out's word; only the named function does"
        );
        assert!(matches!(
            accept_verdict(PaymentVerdict::Underpaid {
                paid: 5,
                required: 10
            }),
            Err(PaymentVerifyError::Underpaid {
                satoshis: 5,
                required: 10
            })
        ));
        assert!(matches!(
            accept_verdict(PaymentVerdict::WrongScript {
                expected: "a".into(),
                actual: "b".into()
            }),
            Err(PaymentVerifyError::WrongScript { expected, actual }) if expected == "a" && actual == "b"
        ));
        assert!(matches!(
            accept_verdict(PaymentVerdict::NoHeaderService),
            Err(PaymentVerifyError::NoHeaderService)
        ));
        assert!(
            !PaymentVerifyError::NoHeaderService.is_server_side(),
            "a misconfiguration is the host's 500, not a 503"
        );
        assert!(matches!(
            accept_verdict(PaymentVerdict::RootMismatch {
                height: 4,
                root: "r".into()
            }),
            Err(PaymentVerifyError::RootMismatch { height: 4, root }) if root == "r"
        ));
    }

    /// The core's faults land on the same-named errors, message intact.
    #[test]
    fn test_fault_mapping_table() {
        let faults = [
            PaymentFault::KeyDerivation("k".into()),
            PaymentFault::Source("s".into()),
        ];
        for fault in faults {
            let text = fault.to_string();
            let err = PaymentVerifyError::from(fault.clone());
            let same_variant = match (&fault, &err) {
                (PaymentFault::KeyDerivation(a), PaymentVerifyError::KeyDerivation(b)) => a == b,
                (PaymentFault::Source(a), PaymentVerifyError::Source(b)) => a == b,
                _ => false,
            };
            assert!(same_variant, "{fault:?} -> {err:?}");
            assert!(!err.is_server_side());
            let _ = text;
        }
    }

    /// The URL service is built only through the gate, and keeps the trimmed
    /// base the gate resolved.
    #[test]
    fn test_url_header_service_is_gated() {
        let service = UrlHeaderService::resolve(Some("  https://headers.example/v1/ ")).unwrap();
        assert_eq!(service.base_url(), "https://headers.example/v1");
        assert!(matches!(
            UrlHeaderService::resolve(Some(DEFAULT_CHAINTRACKS_URL)),
            Err(PaymentVerifyError::NoHeaderService)
        ));
        assert!(matches!(
            UrlHeaderService::resolve(None),
            Err(PaymentVerifyError::NoHeaderService)
        ));
    }

    /// End to end on a correct, proven payment with the header service
    /// injected: the lookup is asked exactly once, at the proof's height; a
    /// matching header accepts, a different one is `RootMismatch` naming the
    /// height and root, and a service error is refused as `Unverifiable`
    /// with `HeaderLookupFailed` at that height (fail-closed, server-side).
    #[tokio::test]
    async fn test_full_verification_spv_outcomes_table() {
        let (_, txid) = beef_with_proven_payment(&our_script(), 1000);

        let (ok, asked) = verify_proven_with(Ok(txid.clone())).await;
        assert_eq!(ok.unwrap(), 1000);
        assert_eq!(asked, vec![PROOF_HEIGHT]);

        let (ok, _) = verify_proven_with(Ok(txid.to_ascii_uppercase())).await;
        assert_eq!(ok.unwrap(), 1000, "root compare is case-insensitive");

        let (err, asked) = verify_proven_with(Ok("00".repeat(32))).await;
        let err = err.unwrap_err();
        assert!(
            matches!(&err, PaymentVerifyError::RootMismatch { height, root }
                if *height == PROOF_HEIGHT && *root == txid),
            "{err}"
        );
        assert_eq!(asked, vec![PROOF_HEIGHT]);

        let (refused, asked) = verify_proven_with(Err("fetch height: timeout".to_string())).await;
        let refused = refused.unwrap_err();
        assert_eq!(
            *reason_of(&refused),
            UnverifiableReason::HeaderLookupFailed {
                height: PROOF_HEIGHT,
                reason: "fetch height: timeout".into()
            },
            "a service error fails closed on the server's side"
        );
        assert!(refused.is_server_side());
        assert_eq!(asked, vec![PROOF_HEIGHT]);
    }

    /// The txid form refuses through the same gate; the txid itself is the
    /// core's (pinned there), carried through unchanged.
    #[tokio::test]
    async fn test_verified_form_shares_the_gate() {
        let (beef, _) = beef_with_proven_payment(&our_script(), 1000);
        let err = verify_brc29_payment_verified(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            &beef,
            0,
            1000,
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, PaymentVerifyError::NoHeaderService));
        let _: fn(VerifiedPayment) -> (u64, String) = |v| (v.satoshis, v.txid);
    }

    /// The named opt-out is the one function that serves with roots
    /// unchecked, and it says so in its log, not in its result. Every other
    /// refusal still refuses through it: a short output, invalid bytes (a
    /// parent the BEEF does not carry, a transaction with no input, garbage).
    #[test]
    fn test_structural_only_is_the_named_opt_out_and_serves_by_name() {
        let (proven, _) = beef_with_proven_payment(&our_script(), 1000);
        let served = verify_brc29_payment_structural_only(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            &proven,
            0,
            1000,
        )
        .unwrap();
        assert_eq!(served, 1000, "opted out of SPV by name");

        let (short, _) = beef_with_proven_payment(&our_script(), 999);
        let err = verify_brc29_payment_structural_only(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            &short,
            0,
            1000,
        )
        .unwrap_err();
        assert!(matches!(err, PaymentVerifyError::Underpaid { .. }), "{err}");

        let unproven = beef_with_unproven_payment(&our_script(), 1000);
        let err = verify_brc29_payment_structural_only(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            &unproven,
            0,
            1000,
        )
        .unwrap_err();
        assert!(
            matches!(reason_of(&err), UnverifiableReason::InvalidBeef { kind, .. } if kind == "InputNamesNoElement"),
            "{err}"
        );

        // A parent with no input: invalid bytes to the reader (bsv-rs 0.4.1,
        // `NoInputs` at its leading byte), refused even by name. 0.4.0's
        // reader read it as valid with no root and the door's `NoProof`
        // refused it.
        let parent = rootless(&[(1000, OP_TRUE.to_vec())]);
        let subject = spending(&parent, &[(1000, hex::decode(our_script()).unwrap())]);
        let (no_input, _) = beef_of(&[&parent, &subject], false);
        let err = verify_brc29_payment_structural_only(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            &no_input,
            0,
            1000,
        )
        .unwrap_err();
        assert!(
            matches!(reason_of(&err), UnverifiableReason::InvalidBeef { offset: 43, kind, .. } if kind == "NoInputs"),
            "a transaction with no input is invalid bytes, even by name: {err}"
        );

        let err = verify_brc29_payment_structural_only(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            &[0u8; 16],
            0,
            1000,
        )
        .unwrap_err();
        assert!(
            matches!(reason_of(&err), UnverifiableReason::InvalidBeef { kind, .. } if kind == "BadVersion"),
            "{err}"
        );
    }

    /// `verify_brc29_payment` with no usable header service is
    /// `NoHeaderService` for a payment that would otherwise pass: never `Ok`,
    /// never a skipped root check. The gate runs before the bytes are read,
    /// so garbage bytes under a missing service are also `NoHeaderService`.
    #[tokio::test]
    async fn test_full_verification_without_header_service_fails_closed() {
        let (beef, _) = beef_with_proven_payment(&our_script(), 1000);
        let no_service: [Option<&str>; 7] = [
            None,
            Some(""),
            Some("  "),
            Some(DEFAULT_CHAINTRACKS_URL),
            Some("https://chaintracks.invalid/"),
            Some("https://headers.invalid"),
            Some("headers.example"),
        ];
        for header_url in no_service {
            let err = verify_brc29_payment(
                SERVER_KEY,
                &sender_identity(),
                "prefix",
                "suffix",
                &beef,
                0,
                1000,
                header_url,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(err, PaymentVerifyError::NoHeaderService),
                "{header_url:?}: {err}"
            );
        }

        let err = verify_brc29_payment(
            SERVER_KEY,
            &sender_identity(),
            "prefix",
            "suffix",
            &[0u8; 16],
            0,
            1000,
            None,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, PaymentVerifyError::NoHeaderService),
            "the gate runs first: {err}"
        );
    }

    #[test]
    fn test_parse_header_response_accepts_both_root_spellings() {
        let camel = r#"{"status":"success","value":{"merkleRoot":"AbCd"}}"#;
        assert_eq!(parse_header_response(camel, 7).unwrap(), "AbCd");
        let lower = r#"{"status":"success","value":{"merkleroot":"ef01"}}"#;
        assert_eq!(parse_header_response(lower, 7).unwrap(), "ef01");
    }

    #[test]
    fn test_parse_header_response_errors_are_service_errors() {
        let not_success = r#"{"status":"error","value":null}"#;
        assert!(parse_header_response(not_success, 7)
            .unwrap_err()
            .contains("status 'error'"));
        let no_value = r#"{"status":"success"}"#;
        assert!(parse_header_response(no_value, 7)
            .unwrap_err()
            .contains("no header at height 7"));
        let no_root = r#"{"status":"success","value":{"height":7}}"#;
        assert!(parse_header_response(no_root, 7)
            .unwrap_err()
            .contains("missing merkleRoot"));
        assert!(parse_header_response("not json", 7)
            .unwrap_err()
            .contains("parse response"));
    }

    #[test]
    fn test_error_display_names_the_fault() {
        let s = PaymentVerifyError::Underpaid {
            satoshis: 5,
            required: 10,
        }
        .to_string();
        assert!(
            s.contains("5 satoshis") && s.contains("10 are required"),
            "{s}"
        );
        let s = PaymentVerifyError::RootMismatch {
            height: 42,
            root: "ab".into(),
        }
        .to_string();
        assert!(s.contains("height 42"), "{s}");
        let s = PaymentVerifyError::NoHeaderService.to_string();
        assert!(
            s.contains("header service") && s.contains("structural_only"),
            "{s}"
        );
        let s = PaymentVerifyError::Unverifiable {
            reason: UnverifiableReason::SpendRefused {
                offset: 40,
                txid: "cd".into(),
                input: Some(0),
                why: "Script(\"x\")".into(),
            },
        }
        .to_string();
        assert!(
            s.contains("transaction cd") && !s.contains("retry the same payment"),
            "a payer-side refusal does not invite the same payment again: {s}"
        );
        let boxed: Box<dyn std::error::Error> = Box::new(PaymentVerifyError::Source("x".into()));
        assert!(boxed.to_string().contains("source"));
    }
    #[test]
    fn mining_tip_response_requires_context_and_known_network() {
        let header = mining_header(serde_json::json!({"height":800000,"time":1700000000,"hash":"aa".repeat(32),"previousHash":"bb".repeat(32)})).unwrap();
        assert_eq!(header.height, 800000);
        assert_eq!(header.time, 1700000000);
        assert!(mining_header(serde_json::json!({"height":800000})).is_err());
        assert_eq!(network_heights("main").unwrap(), (620538, 419328));
        assert_eq!(network_heights("test").unwrap(), (1344302, 770112));
        assert!(network_heights("unknown").is_err());
    }
}

#[cfg(test)]
mod mining_call_tests {
    use super::*;
    #[tokio::test]
    async fn tip_ancestry_fetched_once_per_distinct_header() {
        let calls = std::cell::RefCell::new(std::collections::HashMap::<String, usize>::new());
        let tip = mining_tip_from(|route| {
            *calls.borrow_mut().entry(route.clone()).or_default() += 1;
            async move {
                if route == "getChain" { return Ok(serde_json::json!("main")); }
                let height = if route == "findChainTipHeaderHex" { 800_100 } else {
                    u32::from_str_radix(route.split("hash=").nth(1).unwrap(), 16).unwrap()
                };
                Ok(serde_json::json!({"height": height, "time": height + 900_000_000,
                    "hash": format!("{height:064x}"), "previousHash": format!("{:064x}", height - 1)}))
            }
        }).await.unwrap().unwrap();
        assert_eq!(tip.median_time_past, 900_800_095);
        let calls = calls.borrow();
        assert_eq!(calls.len(), 12);
        assert!(calls.values().all(|count| *count == 1));
        assert_eq!(calls["findChainTipHeaderHex"], 1);
        println!("mining context GETs: tip=1, network=1, distinct parent headers=10 (each once)");
    }

    /// The body of an answer in the wallet server's words: the answer's own
    /// code and the server's `data`, its members those of the server.
    #[test]
    fn a_node_answer_body_carries_the_code_and_the_cause() {
        let not_judged = accept_verdict(PaymentVerdict::Unverifiable {
            reason: UnverifiableReason::NotJudged {
                offset: 0,
                txid: "ab".repeat(32),
                input: Some(1),
                cause: "coinEraUnsettled",
                detail: "the readings differ".into(),
            },
        })
        .unwrap_err();
        let body = not_judged.node_answer_body().unwrap();
        assert_eq!(body["code"], "ERR_NOT_JUDGED");
        assert_eq!(
            body["data"],
            serde_json::json!({"code": "ERR_NOT_JUDGED", "cause": "coinEraUnsettled",
                "txid": "ab".repeat(32), "input": 1})
        );
        let not_final = accept_verdict(PaymentVerdict::Unverifiable {
            reason: UnverifiableReason::SpendRefused {
                offset: 0,
                txid: "cd".repeat(32),
                input: None,
                why: "NonFinal { lock_time: 800051 }".into(),
            },
        })
        .unwrap_err();
        let body = not_final.node_answer_body().unwrap();
        assert_eq!(body["code"], "ERR_PAYMENT_INVALID");
        assert_eq!(body["data"]["code"], "ERR_NOT_FINAL");
        assert_eq!(body["data"]["lockTime"], 800_051);
        assert_eq!(PaymentVerifyError::NoHeaderService.node_answer_body(), None);
    }

    /// Where only the spend's era is in question the check asks the tip's
    /// height alone: one request, the tip's header.
    #[tokio::test]
    async fn the_tips_height_alone_is_one_request() {
        let calls = std::cell::RefCell::new(Vec::<String>::new());
        let height = tip_height_from(|route| {
            calls.borrow_mut().push(route.clone());
            async move {
                Ok(serde_json::json!({"height": 967_896, "time": 1_765_000_000,
                    "hash": "aa".repeat(32), "previousHash": "bb".repeat(32)}))
            }
        })
        .await
        .unwrap();
        assert_eq!(height, Some(967_896));
        assert_eq!(*calls.borrow(), vec!["findChainTipHeaderHex".to_string()]);
    }
}

#[cfg(test)]
mod node_word_tests {
    use super::*;

    /// A spend the check did not settle under the node's word: 422
    /// `ERR_NOT_JUDGED`, neither the server's side nor a refusal of the
    /// payer's bytes; its cause on the wallet server's wire.
    #[test]
    fn a_spend_not_judged_here_is_422_and_names_its_cause() {
        let reason = UnverifiableReason::NotJudged {
            offset: 0,
            txid: "ab".repeat(32),
            input: Some(1),
            cause: "coinEraUnsettled",
            detail: "the coin's readings differ".into(),
        };
        let error = accept_verdict(PaymentVerdict::Unverifiable {
            reason: reason.clone(),
        })
        .unwrap_err();
        assert_eq!(error.response_class(), (422, ERR_NOT_JUDGED));
        assert!(error.is_not_judged() && !error.is_server_side());
        let answer = reason.node_answer().unwrap();
        assert_eq!(
            answer.data(),
            serde_json::json!({
                "code": "ERR_NOT_JUDGED", "cause": "coinEraUnsettled",
                "txid": "ab".repeat(32), "input": 1,
            })
        );
    }

    /// The URL header service is mainnet's unless the host names another
    /// chain.
    #[test]
    fn the_url_service_names_its_chain() {
        let service = UrlHeaderService::resolve(Some("https://headers.example.com")).unwrap();
        assert_eq!(
            service.chain_params(),
            bsv_middleware_core::ChainParams::mainnet()
        );
        let test = service.with_chain_params(bsv_middleware_core::ChainParams::testnet());
        assert_eq!(
            test.chain_params(),
            bsv_middleware_core::ChainParams::testnet()
        );
    }
}

#[cfg(test)]
mod host_header_service_tests {
    use super::*;
    use std::cell::RefCell;

    /// The two ways of sending: a URL's base, and the base every request
    /// through a binding is written on.
    const BASES: [&str; 2] = ["https://headers.example/v1", BOUND_SERVICE_BASE];

    fn answer(status: u16, body: &str) -> std::result::Result<Answer, Unsent> {
        Ok(Answer {
            status,
            body: Ok(body.to_string()),
            retry_after: None,
        })
    }

    /// A refusal that asks a wait, at each route a header service is asked:
    /// the check's answer carries it, by a URL and by a binding.
    #[tokio::test]
    async fn the_wait_a_header_service_asks_reaches_the_checks_answer() {
        let refusal = |retry_after| {
            std::future::ready(Ok(Answer {
                status: 429,
                body: Ok(String::new()),
                retry_after,
            }))
        };
        for base in BASES {
            for asked in [Some(30), None] {
                let one = header_root_from(base, 7, |_| refusal(asked)).await;
                let many = header_roots_from(base, &[7, 9], |_, _| refusal(asked)).await;
                for said in [one.unwrap_err(), many.unwrap_err()] {
                    let service = LookupFn(|_| {
                        std::future::ready(Err::<Option<MerkleRoot>, _>(ServiceError::new(
                            said.clone(),
                        )))
                    });
                    let roots = [(7, "ab".to_string())];
                    let outcome = bsv_middleware_core::check_roots(&roots, &service).await;
                    let bsv_middleware_core::RootsOutcome::Unanswered { height, reason } = outcome
                    else {
                        panic!("{outcome:?}");
                    };
                    let error = accept_verdict(PaymentVerdict::Unverifiable {
                        reason: UnverifiableReason::HeaderLookupFailed { height, reason },
                    })
                    .unwrap_err();
                    assert_eq!(error.retry_after_seconds(), asked, "{error}");
                    assert_eq!(error.response_class().0, 503);
                }
                let tip = chaintracks_from(base, "getChain", |_| refusal(asked)).await;
                assert_eq!(tip.unwrap_err().retry_after_seconds(), asked);
            }
        }
        assert_eq!(
            PaymentVerifyError::NoHeaderService.retry_after_seconds(),
            None
        );
    }

    /// One header's largest answer and 1,000 headers' are inside the bounds.
    #[test]
    fn the_answers_bounds_hold_one_header_and_a_thousand() {
        let (most, hash) = (u32::MAX, "0".repeat(64));
        let one = serde_json::json!({"status": "success", "value": {
            "version": most, "previousHash": hash, "merkleRoot": hash, "time": most,
            "bits": most, "nonce": most, "height": most, "hash": hash}});
        let one = one.to_string().len();
        assert_eq!(one, 362);
        let header = serde_json::json!({"height": most, "hex": "0".repeat(160)});
        let many = serde_json::json!({"status": "success", "value": vec![header; 1000]});
        let many = many.to_string().len();
        assert_eq!(many, 191_030);
        assert!(one < HEADER_ANSWER_BYTES_LIMIT && many < HEADERS_ANSWER_BYTES_LIMIT);
    }

    /// What `send` answers for a call that takes no time but `takes`, against
    /// a timer that has or has not ended.
    async fn sent(ends: bool, answers: bool) -> std::result::Result<Answer, Unsent> {
        let timer = async {
            if !ends {
                std::future::pending::<()>().await
            }
        };
        let call = async {
            if !answers {
                std::future::pending::<()>().await
            }
            answer(200, r#"{"status":"success","value":{"merkleRoot":"ab"}}"#)
        };
        in_time(timer, call).await
    }

    /// A header service that never answers, asked by URL and by binding, for
    /// one height, for many and for the tip: the lookup ends at the time
    /// limit with the fault a status of 400 or more gives, and the payment is
    /// not judged.
    #[tokio::test]
    async fn a_header_service_that_never_answers_ends_at_the_time_limit() {
        assert_eq!(HEADER_SERVICE_TIMEOUT, Duration::from_secs(10));
        for base in BASES {
            assert_eq!(
                header_root_from(base, 7, |_| sent(false, true)).await,
                Ok("ab".to_string()),
                "an answer in time is read"
            );
            let one = header_root_from(base, 7, |_| sent(true, false)).await;
            let one = one.unwrap_err();
            assert_eq!(one, "fetch height 7: no answer within 10 seconds");
            let many = header_roots_from(base, &[7], |_, _| sent(true, false)).await;
            let many = many.unwrap_err();
            assert_eq!(many, "fetch heights: no answer within 10 seconds");
            let tip = chaintracks_from(base, "getChain", |_| sent(true, false)).await;
            assert_eq!(tip.unwrap_err().reason(), "no answer within 10 seconds");
            for reason in [one, many] {
                not_judged_for(reason);
            }
        }
    }

    /// The check's answer where a root's lookup ended with `reason`.
    fn not_judged_for(reason: String) {
        let error = accept_verdict(PaymentVerdict::Unverifiable {
            reason: UnverifiableReason::HeaderLookupFailed { height: 7, reason },
        })
        .unwrap_err();
        assert_eq!(
            error.response_class(),
            (503, "ERR_HEADER_SERVICE_UNAVAILABLE")
        );
    }

    /// An answer read as it arrives, in chunks of `chunk` bytes, and how many
    /// chunks were read.
    async fn read_in(
        body: &str,
        chunk: usize,
        limit: usize,
    ) -> (std::result::Result<String, String>, usize) {
        let pulled = std::cell::Cell::new(0);
        let chunks: Vec<_> = body.as_bytes().chunks(chunk).map(<[u8]>::to_vec).collect();
        let chunks = futures::stream::iter(chunks).map(|c| {
            pulled.set(pulled.get() + 1);
            Ok::<_, String>(c)
        });
        let read = read_answer(chunks, limit).await;
        (read, pulled.get())
    }

    /// An answer at its bound is read, one byte past it is not, by URL and by
    /// binding, for one height and for many: the lookup ends with the fault a
    /// status of 400 or more gives, and the payment is not judged.
    #[tokio::test]
    async fn an_answer_past_its_byte_bound_is_not_read() {
        let one = r#"{"status":"success","value":{"merkleRoot":"ab"}}"#;
        let many = r#"{"status":"success","value":[]}"#;
        let padded = |body: &str, to: usize| format!("{body}{}", " ".repeat(to - body.len()));
        for base in BASES {
            for chunk in [1000, 65_536, usize::MAX] {
                let limit = HEADER_ANSWER_BYTES_LIMIT;
                for (to, want) in [
                    (limit, Ok("ab".to_string())),
                    (
                        limit + 1,
                        Err(format!(
                            "read response: the answer is more than {limit} bytes"
                        )),
                    ),
                ] {
                    let (body, _) = read_in(&padded(one, to), chunk, limit).await;
                    let given = Answer {
                        status: 200,
                        body,
                        retry_after: None,
                    };
                    let got = header_root_from(base, 7, |_| std::future::ready(Ok(given))).await;
                    assert_eq!(got, want);
                    if let Err(reason) = got {
                        not_judged_for(reason);
                    }
                }
                let limit = HEADERS_ANSWER_BYTES_LIMIT;
                for (to, want) in [
                    (limit, Ok(Some(HashMap::new()))),
                    (
                        limit + 1,
                        Err(format!(
                            "read response: the answer is more than {limit} bytes"
                        )),
                    ),
                ] {
                    let (body, _) = read_in(&padded(many, to), chunk, limit).await;
                    let given = Answer {
                        status: 200,
                        body,
                        retry_after: None,
                    };
                    let got =
                        header_roots_from(base, &[7], |_, _| std::future::ready(Ok(given))).await;
                    assert_eq!(got, want);
                }
            }
        }
        // The read ends at the chunk that passes the bound.
        let (read, pulled) = read_in(&"x".repeat(10_000), 10, 95).await;
        assert!(read.is_err());
        assert_eq!(pulled, 10);
    }

    #[test]
    fn a_retry_after_is_read_in_whole_seconds() {
        assert_eq!(retry_after_of("30"), Some(30));
        assert_eq!(retry_after_of(" 0 "), Some(0));
        for unread in ["", "-1", "1.5", "Wed, 21 Oct 2026 07:28:00 GMT"] {
            assert_eq!(retry_after_of(unread), None, "{unread}");
        }
    }

    /// One table for both ways of sending: the same path and query, and the
    /// same reading of a header, a header not found, a status of 400 or
    /// more, a malformed body, a body that does not arrive and a request
    /// that is not answered.
    #[tokio::test]
    async fn a_header_is_asked_and_read_alike_by_url_and_by_binding() {
        type Row = (
            std::result::Result<Answer, Unsent>,
            std::result::Result<&'static str, &'static str>,
        );
        let table = || -> Vec<Row> {
            vec![
                (
                    answer(200, r#"{"status":"success","value":{"merkleRoot":"AbCd"}}"#),
                    Ok("AbCd"),
                ),
                (
                    answer(200, r#"{"status":"success","value":{"merkleroot":"ef01"}}"#),
                    Ok("ef01"),
                ),
                (
                    answer(200, r#"{"status":"success"}"#),
                    Err("no header at height 7"),
                ),
                (
                    answer(200, r#"{"status":"error","value":null}"#),
                    Err("header service status 'error' at height 7"),
                ),
                (answer(400, "x"), Err("header service HTTP 400 at height 7")),
                (answer(404, "x"), Err("header service HTTP 404 at height 7")),
                (answer(429, "x"), Err("header service HTTP 429 at height 7")),
                (answer(503, "x"), Err("header service HTTP 503 at height 7")),
                (
                    answer(200, "not json"),
                    Err("parse response: expected ident at line 1 column 2"),
                ),
                (
                    Ok(Answer {
                        status: 200,
                        body: Err("cut".into()),
                        retry_after: None,
                    }),
                    Err("read response: cut"),
                ),
                (
                    Err(Unsent::Request("bad".into())),
                    Err("request build: bad"),
                ),
                (
                    Err(Unsent::Fetch("lost".into())),
                    Err("fetch height 7: lost"),
                ),
            ]
        };
        for base in BASES {
            for (given, want) in table() {
                let given = RefCell::new(Some(given));
                let asked = RefCell::new(Vec::new());
                let got = header_root_from(base, 7, |url| {
                    asked.borrow_mut().push(url);
                    std::future::ready(given.borrow_mut().take().expect("asked once"))
                })
                .await;
                assert_eq!(got.as_deref().map_err(String::as_str), want, "{base}");
                assert_eq!(
                    *asked.borrow(),
                    [format!("{base}/findHeaderHexForHeight?height=7")]
                );
            }
        }
    }

    /// The route for many heights, by one table for both ways of sending: the
    /// request as the header service reads it, one element a height held and
    /// none for another, no such route told apart from no answer, and an
    /// answer that is not the route's read as no answer.
    #[tokio::test]
    async fn many_heights_are_asked_and_read_alike_by_url_and_by_binding() {
        // An 80-byte header whose root is the bytes 00 to 1f, in wire order.
        let wire: String = (0..32).map(|b| format!("{b:02x}")).collect();
        let shown: String = (0..32).rev().map(|b| format!("{b:02x}")).collect();
        let hex = format!("01000000{}{wire}{}", "aa".repeat(32), "bb".repeat(12));
        let success = |value: serde_json::Value| {
            answer(
                200,
                &serde_json::json!({ "status": "success", "value": value }).to_string(),
            )
        };
        let at = |height: u32| serde_json::json!({ "height": height, "hex": hex });
        let table = || {
            vec![
                (
                    success(serde_json::json!([at(9), at(7)])),
                    Ok(Some(vec![7, 9])),
                ),
                (success(serde_json::json!([at(9)])), Ok(Some(vec![9]))),
                (success(serde_json::json!([])), Ok(Some(vec![]))),
                (answer(404, ""), Ok(None)),
                (answer(405, ""), Ok(None)),
                (answer(429, ""), Err("HTTP 429 for findHeaderHexForHeights")),
                (answer(400, ""), Err("HTTP 400 for findHeaderHexForHeights")),
                (answer(503, ""), Err("HTTP 503 for findHeaderHexForHeights")),
                (answer(204, ""), Err("HTTP 204 for findHeaderHexForHeights")),
                (answer(200, "<html>"), Err("parse response")),
                (
                    answer(200, r#"{"status":"error","value":null}"#),
                    Err("header service status 'error'"),
                ),
                (
                    answer(200, r#"{"status":"success"}"#),
                    Err("response missing value"),
                ),
                (
                    success(serde_json::json!([at(8)])),
                    Err("a header at height 8, not asked for"),
                ),
                (
                    success(serde_json::json!([at(7), at(7)])),
                    Err("two headers at height 7"),
                ),
                (
                    success(serde_json::json!([{ "height": 7, "hex": &hex[2..] }])),
                    Err("header at height 7"),
                ),
                (
                    success(serde_json::json!([{ "height": 7, "hex": "zz".repeat(80) }])),
                    Err("header at height 7"),
                ),
                (
                    Ok(Answer {
                        status: 200,
                        body: Err("cut".into()),
                        retry_after: None,
                    }),
                    Err("read response: cut"),
                ),
                (
                    Err(Unsent::Request("bad".into())),
                    Err("request build: bad"),
                ),
                (
                    Err(Unsent::Fetch("lost".into())),
                    Err("fetch heights: lost"),
                ),
            ]
        };
        for base in BASES {
            for (given, want) in table() {
                let got = header_roots_from(base, &[7, 9], |url, body| {
                    assert_eq!(url, format!("{base}/findHeaderHexForHeights"));
                    assert_eq!(body, r#"{"heights":[7,9]}"#);
                    std::future::ready(given)
                })
                .await;
                match (got, want) {
                    (Ok(got), Ok(want)) => {
                        let want = want.map(|heights: Vec<u32>| {
                            heights
                                .into_iter()
                                .map(|h| (h, MerkleRoot::new(shown.clone())))
                                .collect::<HashMap<_, _>>()
                        });
                        assert_eq!(got, want);
                    }
                    (Err(got), Err(want)) => assert!(got.contains(want), "{got}: {want}"),
                    (got, want) => panic!("{got:?}, want {want:?}"),
                }
            }
        }
    }

    /// The tip's routes, by one table for both ways of sending: 200 alone is
    /// read.
    #[tokio::test]
    async fn the_tips_routes_are_asked_and_read_alike_by_url_and_by_binding() {
        for base in BASES {
            for (given, want) in [
                (
                    answer(200, r#"{"status":"success","value":"main"}"#),
                    Ok(()),
                ),
                (
                    answer(200, r#"{"status":"error"}"#),
                    Err("header service did not answer success"),
                ),
                (answer(204, ""), Err("header service HTTP 204 for getChain")),
                (
                    answer(429, "x"),
                    Err("header service HTTP 429 for getChain"),
                ),
                (Err(Unsent::Fetch("lost".into())), Err("lost")),
                (Err(Unsent::Request("bad".into())), Err("bad")),
            ] {
                let given = RefCell::new(Some(given));
                let got = chaintracks_from(base, "getChain", |url| {
                    assert_eq!(url, format!("{base}/getChain"));
                    std::future::ready(given.borrow_mut().take().expect("asked once"))
                })
                .await;
                match want {
                    Ok(()) => assert_eq!(got.unwrap(), "main"),
                    Err(why) => assert_eq!(got.unwrap_err().reason(), why),
                }
            }
        }
    }

    /// With no binding the service is the URL's; with neither there is none,
    /// as for `UrlHeaderService::resolve`.
    #[test]
    fn with_no_binding_the_url_is_the_service_and_with_neither_there_is_none() {
        let service = HostHeaderService::choose(None, Some(" https://headers.example/v1/ "))
            .unwrap()
            .with_chain_params(bsv_middleware_core::ChainParams::testnet());
        assert!(service.service.is_none());
        assert_eq!(service.at.base_url(), "https://headers.example/v1");
        assert_eq!(
            service.chain_params(),
            bsv_middleware_core::ChainParams::testnet()
        );
        for none in [None, Some(""), Some(DEFAULT_CHAINTRACKS_URL)] {
            assert!(matches!(
                HostHeaderService::choose(None, none),
                Err(PaymentVerifyError::NoHeaderService)
            ));
        }
    }

    /// The host a request through a binding is written on names no service:
    /// the URL gate refuses it.
    #[test]
    fn the_bindings_placeholder_host_is_no_url_a_host_can_name() {
        assert!(matches!(
            UrlHeaderService::resolve(Some(BOUND_SERVICE_BASE)),
            Err(PaymentVerifyError::NoHeaderService)
        ));
    }
}
