//! The request body bounds of the auth layer: a bound on one request's body,
//! and a total over the bodies the layer holds at once.
//!
//! The auth layer reads a request's body before it authenticates the caller
//! (the BRC-104 signature covers the body). It reads at most
//! [`DEFAULT_MAX_REQUEST_BODY_BYTES`] of one request unless the host names
//! another figure, and refuses a body whose declared length is over the
//! figure with nothing read, or stops reading once it holds one byte past it:
//! [`BodyRefusal::TooLarge`], 413 [`ERR_AUTH_BODY_TOO_LARGE`].
//!
//! A Worker's isolate is memory-limited and serves several requests at once,
//! so the layer also keeps a count of the request bodies it is holding at
//! this moment ([`BodyLedger`], one per isolate), and does not read a body
//! that would take the count past [`DEFAULT_MAX_HELD_BODY_BYTES`] unless the
//! host names another figure: [`BodyRefusal::BodiesFull`], 503
//! [`ERR_AUTH_BODIES_FULL`] with `Retry-After`.
//!
//! The bounds are this host's, not a rule of the protocol. Everything here
//! is data: the host reads the body, pushes each chunk through
//! [`BoundedBody`], and renders a refusal with [`BodyRefusal::status`],
//! [`BodyRefusal::to_json`] and [`BodyRefusal::log_line`].

use std::sync::atomic::{AtomicU64, Ordering};

/// The most bytes of one request's body the auth layer reads unless the host
/// names another figure: 8,388,608 (8 MiB), the figure of the reference's
/// auth middleware (`DEFAULT_MAX_REQUEST_BYTES`).
pub const DEFAULT_MAX_REQUEST_BODY_BYTES: u64 = 8 * 1024 * 1024;

/// The most bytes of request bodies the auth layer holds at once in one
/// isolate unless the host names another figure: 33,554,432 (32 MiB), four
/// bodies at [`DEFAULT_MAX_REQUEST_BODY_BYTES`].
///
/// The layer keeps one total for the isolate (see the module's text), smaller
/// than the reference's 64 MiB. A host names another figure at least its bound on a request, or a
/// body at the bound is never read. One total serves every caller: it does not
/// tell a known caller from an unknown one, because the layer holds no session
/// in the isolate and telling them apart would take a storage round trip
/// before every read.
pub const DEFAULT_MAX_HELD_BODY_BYTES: u64 = 32 * 1024 * 1024;

/// The two figures of the auth layer's body bounds, as a host names them to
/// the `_with_body_bounds` entry points of the adapter. [`Default`] is
/// [`DEFAULT_MAX_REQUEST_BODY_BYTES`] and [`DEFAULT_MAX_HELD_BODY_BYTES`], the
/// figures the entry points without the suffix apply. Built with
/// [`BodyBounds::new`] or from the default with the `with_` methods; a later
/// figure joins without changing a host's code. Both figures are this host's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct BodyBounds {
    /// The most bytes of one request's body the layer reads before it
    /// authenticates the caller: 413 [`ERR_AUTH_BODY_TOO_LARGE`] past it.
    pub max_request_body_bytes: u64,
    /// The most bytes of request bodies the layer holds at once in this
    /// isolate, every request it serves counted together: 503
    /// [`ERR_AUTH_BODIES_FULL`] past it. Name a figure at least
    /// `max_request_body_bytes`.
    pub max_held_body_bytes: u64,
}

impl BodyBounds {
    /// The two figures: the bound on one request's body and the total held
    /// at once in the isolate.
    pub const fn new(max_request_body_bytes: u64, max_held_body_bytes: u64) -> Self {
        Self {
            max_request_body_bytes,
            max_held_body_bytes,
        }
    }

    /// These bounds with another bound on one request's body.
    pub const fn with_max_request_body_bytes(mut self, bytes: u64) -> Self {
        self.max_request_body_bytes = bytes;
        self
    }

    /// These bounds with another total held at once in the isolate.
    pub const fn with_max_held_body_bytes(mut self, bytes: u64) -> Self {
        self.max_held_body_bytes = bytes;
        self
    }
}

impl Default for BodyBounds {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_REQUEST_BODY_BYTES, DEFAULT_MAX_HELD_BODY_BYTES)
    }
}

/// The `Retry-After` of a [`BodyRefusal::BodiesFull`] answer, in seconds.
pub const BODIES_FULL_RETRY_AFTER_SECONDS: u64 = 2;

/// The code of a body over the host's bound on one request (413).
pub const ERR_AUTH_BODY_TOO_LARGE: &str = "ERR_AUTH_BODY_TOO_LARGE";

/// The code of a body the host does not read because it is holding as many
/// request bodies as it reads at once (503).
pub const ERR_AUTH_BODIES_FULL: &str = "ERR_AUTH_BODIES_FULL";

/// Why the auth layer did not read (or stopped reading) a request's body.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BodyRefusal {
    /// The body is over the bound on one request: `size` is the declared
    /// length where one was declared (and nothing was read), `None` where the
    /// read stopped at the bound; `budget` is the bound in force. 413.
    TooLarge { size: Option<u64>, budget: u64 },
    /// The body would take the bytes the layer holds at once past the total:
    /// `held` is the count when the body was refused, `total` the figure in
    /// force. 503 with `Retry-After`.
    BodiesFull { held: u64, total: u64 },
}

impl BodyRefusal {
    /// The HTTP status: 413 or 503.
    pub fn status(&self) -> u16 {
        match self {
            Self::TooLarge { .. } => 413,
            Self::BodiesFull { .. } => 503,
        }
    }

    /// The wire code: [`ERR_AUTH_BODY_TOO_LARGE`] or [`ERR_AUTH_BODIES_FULL`].
    pub fn code(&self) -> &'static str {
        match self {
            Self::TooLarge { .. } => ERR_AUTH_BODY_TOO_LARGE,
            Self::BodiesFull { .. } => ERR_AUTH_BODIES_FULL,
        }
    }

    /// The `Retry-After` seconds of the answer, where it has one.
    pub fn retry_after_seconds(&self) -> Option<u64> {
        match self {
            Self::TooLarge { .. } => None,
            Self::BodiesFull { .. } => Some(BODIES_FULL_RETRY_AFTER_SECONDS),
        }
    }

    /// The answer's JSON body: `code` and `description`; for a body over the
    /// bound also `budget`, and `size` where a length was declared.
    pub fn to_json(&self) -> serde_json::Value {
        let mut body = serde_json::json!({
            "code": self.code(),
            "description": self.to_string(),
        });
        if let Self::TooLarge { size, budget } = self {
            body["budget"] = serde_json::json!(budget);
            if let Some(size) = size {
                body["size"] = serde_json::json!(size);
            }
        }
        body
    }

    /// The one line a refusal leaves for a host to count.
    pub fn log_line(&self) -> String {
        match self {
            Self::TooLarge { size, budget } => {
                let size = size.map_or_else(|| "none".to_string(), |s| s.to_string());
                format!(
                    "auth.body_refused code={ERR_AUTH_BODY_TOO_LARGE} size={size} budget={budget}"
                )
            }
            Self::BodiesFull { held, total } => {
                format!("auth.body_refused code={ERR_AUTH_BODIES_FULL} held={held} total={total}")
            }
        }
    }
}

impl std::fmt::Display for BodyRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge {
                size: Some(size),
                budget,
            } => write!(
                f,
                "This request's body is {size} bytes, and this host reads at most {budget} bytes of a request: a bound of this host."
            ),
            Self::TooLarge { size: None, budget } => write!(
                f,
                "This request's body is more than {budget} bytes, the most this host reads of a request: a bound of this host."
            ),
            Self::BodiesFull { .. } => f.write_str(
                "This host is holding as many request bodies as it reads at once; send the request again shortly: a bound of this host, not a fault of the request.",
            ),
        }
    }
}

impl std::error::Error for BodyRefusal {}

/// A `Content-Length` value as a length: decimal digits only (surrounding
/// spaces allowed). Anything else is no declared length, and the body is read
/// under the bound as it arrives.
pub fn declared_length(content_length: Option<&str>) -> Option<u64> {
    let value = content_length?.trim();
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // Digits that overflow a u64 are more than any bound.
    Some(value.parse::<u64>().unwrap_or(u64::MAX))
}

/// The count of request-body bytes the auth layer holds at this moment: one
/// per isolate (a host keeps it in a `static`). [`BoundedBody`] charges it as
/// it reserves room for a body and releases its charge when it is dropped or
/// hands its bytes over ([`BoundedBody::into_vec`]), on every path.
#[derive(Debug, Default)]
pub struct BodyLedger {
    held: AtomicU64,
}

impl BodyLedger {
    /// An empty count.
    pub const fn new() -> Self {
        Self {
            held: AtomicU64::new(0),
        }
    }

    /// The bytes held at this moment.
    pub fn held(&self) -> u64 {
        self.held.load(Ordering::SeqCst)
    }

    /// Charge `bytes` if the count stays at or under `total`; otherwise the
    /// count as it stood.
    fn charge(&self, bytes: u64, total: u64) -> Result<(), u64> {
        let mut held = self.held.load(Ordering::SeqCst);
        loop {
            let Some(after) = held.checked_add(bytes).filter(|after| *after <= total) else {
                return Err(held);
            };
            match self
                .held
                .compare_exchange_weak(held, after, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return Ok(()),
                Err(now) => held = now,
            }
        }
    }

    fn release(&self, bytes: u64) {
        self.held.fetch_sub(bytes, Ordering::SeqCst);
    }
}

/// One request's body as the layer reads it: admitted against the bound and
/// the total before any byte is read ([`BoundedBody::admit`]), then filled
/// chunk by chunk ([`BoundedBody::push`]) up to the bound plus one byte. Its
/// room is charged to the [`BodyLedger`] before it is reserved, and the
/// charge is released when the value is dropped or its bytes are handed over.
#[derive(Debug)]
pub struct BoundedBody<'a> {
    ledger: &'a BodyLedger,
    bytes: Vec<u8>,
    charged: u64,
    budget: u64,
    total: u64,
}

impl<'a> BoundedBody<'a> {
    /// Admit a body before any of it is read: a declared length over `budget`
    /// is [`BodyRefusal::TooLarge`] with the length as its `size`; then room
    /// for the declared length (none where no length was declared) is charged
    /// to `ledger` under `total`, or the body is [`BodyRefusal::BodiesFull`].
    pub fn admit(
        ledger: &'a BodyLedger,
        declared: Option<u64>,
        budget: u64,
        total: u64,
    ) -> Result<Self, BodyRefusal> {
        if let Some(size) = declared.filter(|size| *size > budget) {
            return Err(BodyRefusal::TooLarge {
                size: Some(size),
                budget,
            });
        }
        let room = declared.unwrap_or(0);
        ledger
            .charge(room, total)
            .map_err(|held| BodyRefusal::BodiesFull { held, total })?;
        let mut body = Self {
            ledger,
            bytes: Vec::new(),
            charged: room,
            budget,
            total,
        };
        body.bytes
            .reserve_exact(usize::try_from(room).unwrap_or(usize::MAX));
        Ok(body)
    }

    /// The most bytes this body keeps: the bound plus one.
    fn ceiling(&self) -> u64 {
        self.budget.saturating_add(1)
    }

    /// Append the next chunk. At most the bound plus one byte is kept; once
    /// the body holds one byte past the bound it is
    /// [`BodyRefusal::TooLarge`] with no `size`, and the caller reads no
    /// further. Room past the charged room is charged first, never past the
    /// bound plus one, or the body is [`BodyRefusal::BodiesFull`].
    pub fn push(&mut self, chunk: &[u8]) -> Result<(), BodyRefusal> {
        let len = self.bytes.len() as u64;
        let take = (chunk.len() as u64).min(self.ceiling() - len);
        let needed = len + take;
        if needed > self.charged {
            let room = needed
                .max(self.charged.saturating_mul(2))
                .min(self.ceiling());
            self.ledger
                .charge(room - self.charged, self.total)
                .map_err(|held| BodyRefusal::BodiesFull {
                    held,
                    total: self.total,
                })?;
            self.charged = room;
        }
        if needed as usize > self.bytes.capacity() {
            self.bytes
                .reserve_exact(self.charged as usize - self.bytes.len());
        }
        self.bytes.extend_from_slice(&chunk[..take as usize]);
        if self.bytes.len() as u64 > self.budget {
            return Err(BodyRefusal::TooLarge {
                size: None,
                budget: self.budget,
            });
        }
        Ok(())
    }

    /// The bytes read so far.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The number of bytes read so far.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether no byte has been read.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The bytes the body has room for: never more than the bound plus one.
    pub fn capacity(&self) -> usize {
        self.bytes.capacity()
    }

    /// Hand the bytes over: from here they are the caller's, and the charge
    /// is released.
    pub fn into_vec(mut self) -> Vec<u8> {
        std::mem::take(&mut self.bytes)
    }
}

impl Drop for BoundedBody<'_> {
    fn drop(&mut self) {
        self.ledger.release(self.charged);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BIG: u64 = 1 << 40;

    #[test]
    fn the_bounds_default_to_the_two_figures_and_take_a_hosts_own() {
        let d = BodyBounds::default();
        assert_eq!(d.max_request_body_bytes, 8_388_608);
        assert_eq!(d.max_held_body_bytes, 33_554_432);
        let host = d
            .with_max_request_body_bytes(64)
            .with_max_held_body_bytes(256);
        assert_eq!(host, BodyBounds::new(64, 256));
        assert_eq!(BodyBounds::new(64, 256).max_held_body_bytes, 256);
    }

    #[test]
    fn exactly_the_bound_is_read_in_chunks_of_every_size() {
        let body: Vec<u8> = (0..64u8).collect();
        for chunk in 1..=body.len() + 1 {
            for declared in [None, Some(64)] {
                let ledger = BodyLedger::new();
                let mut read = BoundedBody::admit(&ledger, declared, 64, BIG).unwrap();
                for part in body.chunks(chunk) {
                    read.push(part).unwrap();
                    assert!(read.capacity() <= 65);
                }
                assert_eq!(read.bytes(), &body[..]);
                assert_eq!(read.into_vec(), body);
                assert_eq!(ledger.held(), 0, "handed over, released");
            }
        }
    }

    #[test]
    fn one_byte_over_is_refused_holding_the_bound_plus_one() {
        let body = [7u8; 65];
        for chunk in 1..=66 {
            let ledger = BodyLedger::new();
            let mut read = BoundedBody::admit(&ledger, None, 64, BIG).unwrap();
            let mut refused = None;
            for part in body.chunks(chunk) {
                if let Err(r) = read.push(part) {
                    refused = Some(r);
                    break;
                }
            }
            assert_eq!(
                refused,
                Some(BodyRefusal::TooLarge {
                    size: None,
                    budget: 64
                })
            );
            assert_eq!(read.len(), 65);
            assert!(read.capacity() <= 65);
            assert!(ledger.held() <= 65);
            drop(read);
            assert_eq!(ledger.held(), 0);
        }
        // A chunk far larger than the bound keeps the bound plus one.
        let ledger = BodyLedger::new();
        let mut read = BoundedBody::admit(&ledger, None, 64, BIG).unwrap();
        assert!(read.push(&[1u8; 4096]).is_err());
        assert_eq!(read.len(), 65);
        assert!(read.capacity() <= 65);
    }

    #[test]
    fn a_declared_length_over_the_bound_is_refused_before_any_charge() {
        let ledger = BodyLedger::new();
        let refused = BoundedBody::admit(&ledger, Some(65), 64, BIG).unwrap_err();
        assert_eq!(
            refused,
            BodyRefusal::TooLarge {
                size: Some(65),
                budget: 64
            }
        );
        assert_eq!(ledger.held(), 0);
        assert_eq!(refused.status(), 413);
        assert!(BoundedBody::admit(&ledger, Some(64), 64, BIG).is_ok());
    }

    #[test]
    fn the_total_refuses_a_body_that_would_pass_it_and_admits_it_once_released() {
        let ledger = BodyLedger::new();
        let first = BoundedBody::admit(&ledger, Some(60), 64, 100).unwrap();
        assert_eq!(ledger.held(), 60);
        let refused = BoundedBody::admit(&ledger, Some(41), 64, 100).unwrap_err();
        assert_eq!(
            refused,
            BodyRefusal::BodiesFull {
                held: 60,
                total: 100
            }
        );
        assert_eq!(refused.status(), 503);
        assert_eq!(refused.retry_after_seconds(), Some(2));
        assert_eq!(ledger.held(), 60, "a refused body charges nothing");
        let fits = BoundedBody::admit(&ledger, Some(40), 64, 100).unwrap();
        assert_eq!(ledger.held(), 100);
        drop(fits);
        drop(first);
        assert_eq!(ledger.held(), 0);
        let again = BoundedBody::admit(&ledger, Some(41), 64, 100).unwrap();
        assert_eq!(ledger.held(), 41);
        drop(again);
    }

    #[test]
    fn an_undeclared_body_is_charged_as_it_grows_and_refused_at_the_total() {
        let ledger = BodyLedger::new();
        let one = BoundedBody::admit(&ledger, Some(45), 64, 100).unwrap();
        let other = BoundedBody::admit(&ledger, Some(45), 64, 100).unwrap();
        let mut read = BoundedBody::admit(&ledger, None, 64, 100).unwrap();
        assert_eq!(ledger.held(), 90);
        read.push(&[0u8; 10]).unwrap();
        assert_eq!(ledger.held(), 100);
        assert_eq!(
            read.push(&[0u8; 1]).unwrap_err(),
            BodyRefusal::BodiesFull {
                held: 100,
                total: 100
            }
        );
        drop(read);
        drop(other);
        drop(one);
        assert_eq!(ledger.held(), 0);
    }

    #[test]
    fn declared_length_reads_decimal_digits_only() {
        assert_eq!(declared_length(Some("0")), Some(0));
        assert_eq!(declared_length(Some(" 65 ")), Some(65));
        assert_eq!(
            declared_length(Some("99999999999999999999999")),
            Some(u64::MAX)
        );
        for not_a_length in ["", " ", "-1", "+1", "1e3", "0x10", "1,2"] {
            assert_eq!(declared_length(Some(not_a_length)), None, "{not_a_length}");
        }
        assert_eq!(declared_length(None), None);
    }

    #[test]
    fn the_three_bodies_and_the_two_lines() {
        let declared = BodyRefusal::TooLarge {
            size: Some(65),
            budget: 64,
        };
        assert_eq!(
            declared.to_json().to_string(),
            r#"{"budget":64,"code":"ERR_AUTH_BODY_TOO_LARGE","description":"This request's body is 65 bytes, and this host reads at most 64 bytes of a request: a bound of this host.","size":65}"#
        );
        let read = BodyRefusal::TooLarge {
            size: None,
            budget: 64,
        };
        assert_eq!(
            read.to_json().to_string(),
            r#"{"budget":64,"code":"ERR_AUTH_BODY_TOO_LARGE","description":"This request's body is more than 64 bytes, the most this host reads of a request: a bound of this host."}"#
        );
        let full = BodyRefusal::BodiesFull {
            held: 60,
            total: 100,
        };
        assert_eq!(
            full.to_json().to_string(),
            r#"{"code":"ERR_AUTH_BODIES_FULL","description":"This host is holding as many request bodies as it reads at once; send the request again shortly: a bound of this host, not a fault of the request."}"#
        );
        assert_eq!(
            declared.log_line(),
            "auth.body_refused code=ERR_AUTH_BODY_TOO_LARGE size=65 budget=64"
        );
        assert_eq!(
            read.log_line(),
            "auth.body_refused code=ERR_AUTH_BODY_TOO_LARGE size=none budget=64"
        );
        assert_eq!(
            full.log_line(),
            "auth.body_refused code=ERR_AUTH_BODIES_FULL held=60 total=100"
        );
    }

    #[test]
    fn the_defaults() {
        assert_eq!(DEFAULT_MAX_REQUEST_BODY_BYTES, 8_388_608);
        assert_eq!(DEFAULT_MAX_HELD_BODY_BYTES, 33_554_432);
        assert_eq!(
            DEFAULT_MAX_HELD_BODY_BYTES,
            4 * DEFAULT_MAX_REQUEST_BODY_BYTES
        );
        assert_eq!(128_000_000 - 2 * DEFAULT_MAX_HELD_BODY_BYTES, 60_891_136);
    }
}
