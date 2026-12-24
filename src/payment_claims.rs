//! Exact M14 payment-prefix bindings and separate idempotency claims on D1.
//!
//! Use [`D1PrefixStore`] with the stock middleware, or [`payment_prefix_gate_hold`]
//! before any wallet call in a custom door.
//!
//! A release frees only the attempt that took the claim (0.8.2): every take
//! and re-take by [`payment_prefix_gate_hold`], [`take_payment_prefix`] or
//! the stock door writes a fresh attempt token, and the release consumes the
//! hold the take handed back ([`release_payment_hold`]): a release made
//! twice, or after another attempt has re-taken the prefix, changes nothing
//! and answers `Unchanged`. On those rows `agent` holds the host's label,
//! `#`, then the token (32 lowercase hex characters). One rule tells the
//! two apart (`attempt_token_in`): every take that writes a prefix row
//! refuses a label with a control character or one the rule reads as
//! carrying a token, and the token takes refuse a label holding `#`; both
//! releases decide by the rule. The release with no token
//! ([`release_payment_prefix`], deprecated) frees no row taken with a token
//! and every row the token-less take can write. [`claim_payment_nonce`]
//! writes `agent` exactly as its caller gives it and never rewrites a row it
//! did not take. No migration: the token lives in the existing `agent`
//! column.
//!
//! Bindings never expire. The upsert
//! and the two classifying reads run in one D1 batch transaction. Before deploying
//! 0.7.0, run both [`PAYMENT_CLAIMS_MIGRATION`] statements ONCE on existing
//! tables. Legacy rows remain closed (`PrefixClaim::Unknown`). Refund keys
//! keep their delete-on-release behavior through [`D1ClaimStore`].
//!
//! The wire table of [`payment_prefix_gate_hold`] and `payment_prefix_gate` (the host signs the returned body with BRC-104):
//!
//! | Claim | Result |
//! |---|---|
//! | Won / Retaken | Proceed |
//! | SameTransaction / Unknown | 409 ERR_PAYMENT_REPLAYED |
//! | OtherTransaction | 400 ERR_PAYMENT_INVALID, no internalize or refund |
//! | Fault, Closed | 503 ERR_PAYMENT_UNAVAILABLE, retryable, quote kept, Retry-After: 5 |
//! | Fault, Open | Deprecated compatibility only; every door must use Closed |
//! No body of this gate includes a txid or internal fault detail (the stock
//! door's 409 of a payment the wallet did not take as new names its txid).

use bsv_middleware_core::{
    AttemptToken, HoldRelease, PaymentPrefixStore, PrefixClaim, PrefixHold, PrefixTake, StoreError,
};
use serde::Deserialize;
use wasm_bindgen::JsValue;
use worker::D1Database;
use worker::Env;

/// The `payment_claims` table, as one statement for a D1 migration.
pub const PAYMENT_CLAIMS_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS payment_claims (\
    nonce TEXT PRIMARY KEY, agent TEXT, created_at INTEGER, \
    txid TEXT, released INTEGER NOT NULL DEFAULT 0\
)";

/// Run each statement ONCE on a pre-M14 table before deploying adapter 0.7.0.
pub const PAYMENT_CLAIMS_MIGRATION: &[&str] = &[
    "ALTER TABLE payment_claims ADD COLUMN txid TEXT",
    "ALTER TABLE payment_claims ADD COLUMN released INTEGER NOT NULL DEFAULT 0",
];

const CLAIM_SQL: &str =
    "INSERT OR IGNORE INTO payment_claims (nonce, agent, created_at) VALUES (?, ?, unixepoch())";
const RELEASE_SQL: &str = "DELETE FROM payment_claims WHERE nonce = ? AND txid IS NULL";
/// A take and a re-take, one statement. A re-take writes the re-taking
/// attempt's `agent` (with the token after [`ATTEMPT_SEPARATOR`] when the
/// attempt has one), so the earlier attempt's token no longer matches.
const PREFIX_CLAIM_SQL: &str = "INSERT INTO payment_claims (nonce, agent, created_at, txid, released) VALUES (?1, ?2, unixepoch(), ?3, 0) \
    ON CONFLICT(nonce) DO UPDATE SET released = 0, agent = excluded.agent \
    WHERE payment_claims.txid = excluded.txid AND payment_claims.released = 1";
const PREFIX_READ_SQL: &str = "SELECT txid FROM payment_claims WHERE nonce = ?1";
/// A release's first statement: the `agent` of the prefix's row bound to
/// `txid`, while it is held. A held row's `agent` does not change (a
/// re-take writes only a released row).
const PREFIX_HELD_SQL: &str =
    "SELECT agent FROM payment_claims WHERE nonce = ?1 AND txid = ?2 AND released = 0";
/// A release's second statement, once [`attempt_token_in`] has judged the
/// `agent` it read: the row is freed only while it is still held under that
/// same `agent`.
const PREFIX_FREE_SQL: &str = "UPDATE payment_claims SET released = 1 \
    WHERE nonce = ?1 AND txid = ?2 AND released = 0 AND agent IS ?3";

/// What separates the host's label from the attempt's token in the
/// `agent` column of a row taken with a token: `<label>#<32 hex>`. A token
/// is lowercase hex, so it never holds `#`; a label that holds `#` is
/// refused at the take (before any store call), so the column splits at
/// its one `#`.
pub const ATTEMPT_SEPARATOR: char = '#';

/// The number of characters of an attempt token's text (lowercase hex).
const TOKEN_HEX_LEN: usize = 32;

/// The attempt token an `agent` text carries, if it carries one: its last
/// 33 characters are [`ATTEMPT_SEPARATOR`] and 32 lowercase hex characters.
/// The one rule telling a row taken with a token from any other: every
/// take refuses a label it would misread, and both releases decide by it.
fn attempt_token_in(agent: &str) -> Option<&str> {
    let at = agent.len().checked_sub(TOKEN_HEX_LEN + 1)?;
    let hex = agent.get(at..)?.strip_prefix(ATTEMPT_SEPARATOR)?;
    hex.bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        .then_some(hex)
}

/// A host's label, checked at every take that writes a prefix row, before
/// any store call: no control character (NUL included); never read as
/// carrying a token ([`attempt_token_in`]); and, on a take that writes a
/// token after it, no [`ATTEMPT_SEPARATOR`].
fn check_label(label: &str, writes_token: bool) -> Result<(), String> {
    if label.chars().any(char::is_control) {
        return Err("the agent label must not contain a control character".into());
    }
    if writes_token && label.contains(ATTEMPT_SEPARATOR) {
        return Err(format!(
            "the agent label must not contain '{ATTEMPT_SEPARATOR}' (it separates the label from the attempt's token)"
        ));
    }
    if attempt_token_in(label).is_some() {
        return Err(format!(
            "the agent label must not end in '{ATTEMPT_SEPARATOR}' and {TOKEN_HEX_LEN} lowercase hex characters (it would be read as carrying an attempt token)"
        ));
    }
    Ok(())
}

/// The `agent` written by a take with a token: the label, the separator,
/// the token, read back by [`attempt_token_in`] as carrying exactly that
/// token. A label [`check_label`] refuses is refused.
fn attempt_agent(agent: &str, token: &AttemptToken) -> Result<String, String> {
    check_label(agent, true)?;
    let hex = token.to_hex();
    let written = format!("{agent}{ATTEMPT_SEPARATOR}{hex}");
    if attempt_token_in(&written) != Some(hex.as_str()) {
        return Err("the attempt token is not read back from its agent".into());
    }
    Ok(written)
}

/// Whether the release with no attempt frees a held row whose `agent` is
/// this: only a row that carries no token.
fn plain_release_frees(agent: Option<&str>) -> bool {
    agent.and_then(attempt_token_in).is_none()
}

/// Whether the release of the hold carrying `token` frees a held row whose
/// `agent` is this: only a row that carries that token.
fn hold_release_frees(agent: Option<&str>, token: &AttemptToken) -> bool {
    agent.and_then(attempt_token_in) == Some(token.to_hex().as_str())
}

/// `INSERT OR IGNORE` reports a changed row only when the insert took; a
/// missing row count is treated as NOT won (never fail open on the money path).
fn claim_won(changes: Option<usize>) -> bool {
    changes.unwrap_or(0) > 0
}

/// Atomically claim an idempotency key (for example, a refund-once key).
/// Never use this helper for a payment derivation prefix.
///
/// - `Ok(true)`: this call won the claim (fresh); proceed.
/// - `Ok(false)`: the nonce was already claimed (concurrent or sequential
///   replay); reject without serving.
/// - `Err(_)`: storage fault; the caller decides fail-open vs fail-closed.
///
/// `agent` is recorded for diagnostics only.
pub async fn claim_payment_nonce(
    db: &D1Database,
    nonce: &str,
    agent: &str,
) -> std::result::Result<bool, String> {
    let stmt = db
        .prepare(CLAIM_SQL)
        .bind(&[JsValue::from_str(nonce), JsValue::from_str(agent)])
        .map_err(|e| format!("claim bind: {}", e))?;
    let res = stmt.run().await.map_err(|e| format!("claim run: {}", e))?;
    let changes = res
        .meta()
        .map_err(|e| format!("claim meta: {}", e))?
        .and_then(|m| m.changes);
    Ok(claim_won(changes))
}

/// Release an idempotency key best-effort. Never releases a bound payment prefix.
pub async fn release_payment_nonce(db: &D1Database, nonce: &str) {
    if let Ok(stmt) = db.prepare(RELEASE_SQL).bind(&[JsValue::from_str(nonce)]) {
        let _ = stmt.run().await;
    }
}

/// A D1 `payment_claims` table as the core's
/// [`ClaimStore`](bsv_middleware_core::ClaimStore): [`claim_payment_nonce`]
/// and [`release_payment_nonce`] behind the trait, for code written against
/// the core. A storage fault is a [`StoreError`].
pub struct D1ClaimStore<'a>(pub &'a D1Database);

impl bsv_middleware_core::ClaimStore for D1ClaimStore<'_> {
    async fn claim(
        &self,
        key: &str,
        agent: &str,
    ) -> std::result::Result<bool, bsv_middleware_core::StoreError> {
        claim_payment_nonce(self.0, key, agent)
            .await
            .map_err(bsv_middleware_core::StoreError::new)
    }

    async fn release(&self, key: &str) -> std::result::Result<(), bsv_middleware_core::StoreError> {
        release_payment_nonce(self.0, key).await;
        Ok(())
    }
}

/// Exact, permanent M14 bindings on a D1 `payment_claims` table.
pub struct D1PrefixStore<'a>(pub &'a D1Database);

#[derive(Deserialize)]
struct PrefixRow {
    txid: Option<String>,
}

/// `existed`: the prefix's row was there before the upsert, read in the
/// same batch. A changed row that existed is the upsert's update branch: the
/// bound transaction re-taking its released attempt, `Retaken`; one statement
/// decides it, so one re-take alone is answered so.
fn classify_prefix(
    changes: Option<usize>,
    existed: bool,
    row: Option<PrefixRow>,
    txid: &str,
) -> Result<PrefixClaim, String> {
    if changes == Some(1) {
        return Ok(if existed {
            PrefixClaim::Retaken
        } else {
            PrefixClaim::Won
        });
    }
    match row {
        Some(PrefixRow { txid: Some(bound) }) if bound == txid => Ok(PrefixClaim::SameTransaction),
        Some(PrefixRow { txid: Some(_) }) => Ok(PrefixClaim::OtherTransaction),
        Some(PrefixRow { txid: None }) => Ok(PrefixClaim::Unknown),
        None => Err("prefix claim batch returned no binding".into()),
    }
}

fn validate_txid(txid: &str) -> Result<(), String> {
    if txid.len() == 64
        && txid
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(())
    } else {
        Err("payment txid must be 64 lowercase hex characters".into())
    }
}

/// Claim a prefix with one atomic upsert, a read before it and a read after
/// it, in the same D1 batch. A re-take of a released attempt is `Retaken`.
/// A missing change count never grants a win; a missing row is a fault.
/// A txid that is not 64 lowercase hex characters faults before any store call.
///
/// `agent` is written as given, with no attempt token: [`take_payment_prefix`]
/// is the take whose hold a release can be bound to. A label with a
/// control character, or one ending in `#` and 32 lowercase hex characters
/// (it would be read as carrying a token, and the release with no token
/// would not free it), faults before any store call.
pub async fn claim_payment_prefix(
    db: &D1Database,
    prefix: &str,
    txid: &str,
    agent: &str,
) -> Result<PrefixClaim, String> {
    validate_txid(txid)?;
    check_label(agent, false)?;
    prefix_batch(db, prefix, txid, agent).await
}

/// Take a prefix as one attempt: [`claim_payment_prefix`]'s batch, with a
/// fresh [`AttemptToken`] (128 bits from the platform's generator) written
/// in `agent` after the host's label (`<label>#<token>`, see
/// [`ATTEMPT_SEPARATOR`]) on the take and on a re-take. A `Won` or
/// `Retaken` claim hands back the attempt's [`PrefixHold`]; only
/// [`release_payment_hold_in`] with that hold frees the row. A txid that is
/// not 64 lowercase hex characters, or a label holding `#` or a control
/// character, faults before any store call.
pub async fn take_payment_prefix(
    db: &D1Database,
    prefix: &str,
    txid: &str,
    agent: &str,
) -> Result<PrefixTake, String> {
    let (token, agent) = prepare_take(txid, agent)?;
    let claim = prefix_batch(db, prefix, txid, &agent).await?;
    Ok(PrefixTake::of(claim, PrefixHold::new(prefix, txid, token)))
}

/// A take's checks before any store call, and its token and `agent`.
fn prepare_take(txid: &str, agent: &str) -> Result<(AttemptToken, String), String> {
    validate_txid(txid)?;
    let token = AttemptToken::random().map_err(|e| e.to_string())?;
    let agent = attempt_agent(agent, &token)?;
    Ok((token, agent))
}

/// Release one attempt's hold: the row is freed only while that attempt
/// holds it. `Freed` when a row changed; `Unchanged` when none did (the
/// hold was released already, or another attempt has re-taken the prefix;
/// a hold with no token frees nothing here). A missing change count is a
/// fault.
pub async fn release_payment_hold_in(
    db: &D1Database,
    hold: PrefixHold,
) -> Result<HoldRelease, String> {
    let Some(token) = hold.token() else {
        return Ok(HoldRelease::Unchanged);
    };
    let Some(agent) = held_agent(db, hold.prefix(), hold.txid()).await? else {
        return Ok(HoldRelease::Unchanged);
    };
    if !hold_release_frees(agent.as_deref(), &token) {
        return Ok(HoldRelease::Unchanged);
    }
    hold_released(free_held(db, hold.prefix(), hold.txid(), agent.as_deref()).await?)
}

/// The `agent` of the prefix's row bound to `txid` while it is held
/// ([`PREFIX_HELD_SQL`]): `None` when no such row is held.
async fn held_agent(
    db: &D1Database,
    prefix: &str,
    txid: &str,
) -> Result<Option<Option<String>>, String> {
    #[derive(Deserialize)]
    struct Held {
        agent: Option<String>,
    }
    let rows = db
        .prepare(PREFIX_HELD_SQL)
        .bind(&[prefix.into(), txid.into()])
        .map_err(|e| e.to_string())?
        .all()
        .await
        .map_err(|e| e.to_string())?
        .results::<Held>()
        .map_err(|e| e.to_string())?;
    Ok(rows.into_iter().next().map(|held| held.agent))
}

/// Frees the prefix's row bound to `txid` while it is still held under
/// `agent` ([`PREFIX_FREE_SQL`]): the rows changed, as D1 counts them.
async fn free_held(
    db: &D1Database,
    prefix: &str,
    txid: &str,
    agent: Option<&str>,
) -> Result<Option<usize>, String> {
    let agent = agent.map_or(JsValue::NULL, JsValue::from_str);
    let result = db
        .prepare(PREFIX_FREE_SQL)
        .bind(&[prefix.into(), txid.into(), agent])
        .map_err(|e| e.to_string())?
        .run()
        .await
        .map_err(|e| e.to_string())?;
    Ok(result
        .meta()
        .map_err(|e| e.to_string())?
        .and_then(|m| m.changes))
}

/// A release of a hold changed one row, or none; no count is a fault.
fn hold_released(changes: Option<usize>) -> Result<HoldRelease, String> {
    match changes {
        Some(0) => Ok(HoldRelease::Unchanged),
        Some(_) => Ok(HoldRelease::Freed),
        None => Err("prefix release returned no change count".into()),
    }
}

/// The upsert between its two classifying reads, one D1 batch.
async fn prefix_batch(
    db: &D1Database,
    prefix: &str,
    txid: &str,
    agent: &str,
) -> Result<PrefixClaim, String> {
    let before = db
        .prepare(PREFIX_READ_SQL)
        .bind(&[prefix.into()])
        .map_err(|e| e.to_string())?;
    let claim = db
        .prepare(PREFIX_CLAIM_SQL)
        .bind(&[prefix.into(), agent.into(), txid.into()])
        .map_err(|e| e.to_string())?;
    let read = db
        .prepare(PREFIX_READ_SQL)
        .bind(&[prefix.into()])
        .map_err(|e| e.to_string())?;
    let results = db
        .batch(vec![before, claim, read])
        .await
        .map_err(|e| e.to_string())?;
    if results.len() != 3 {
        return Err("prefix claim batch returned incomplete results".into());
    }
    if results.iter().any(|result| !result.success()) {
        return Err("prefix claim batch failed".into());
    }
    let existed = !results[0]
        .results::<PrefixRow>()
        .map_err(|e| e.to_string())?
        .is_empty();
    let changes = results[1]
        .meta()
        .map_err(|e| e.to_string())?
        .and_then(|m| m.changes);
    let row = results[2]
        .results::<PrefixRow>()
        .map_err(|e| e.to_string())?
        .into_iter()
        .next();
    classify_prefix(changes, existed, row, txid)
}

impl PaymentPrefixStore for D1PrefixStore<'_> {
    async fn claim_prefix(
        &self,
        prefix: &str,
        txid: &str,
        agent: &str,
    ) -> Result<PrefixClaim, StoreError> {
        claim_payment_prefix(self.0, prefix, txid, agent)
            .await
            .map_err(StoreError::new)
    }
    /// Frees the prefix's row bound to `txid` while it is held and carries
    /// no attempt token; a row taken with a token, or one not held, is left
    /// as it is. Answers `Ok(())` either way, as it always has.
    async fn release_prefix(&self, prefix: &str, txid: &str) -> Result<(), StoreError> {
        let held = held_agent(self.0, prefix, txid)
            .await
            .map_err(StoreError::new)?;
        if let Some(agent) = held {
            if plain_release_frees(agent.as_deref()) {
                free_held(self.0, prefix, txid, agent.as_deref())
                    .await
                    .map_err(StoreError::new)?;
            }
        }
        Ok(())
    }

    async fn take_prefix(
        &self,
        prefix: &str,
        txid: &str,
        agent: &str,
    ) -> Result<PrefixTake, StoreError> {
        take_payment_prefix(self.0, prefix, txid, agent)
            .await
            .map_err(StoreError::new)
    }

    async fn release_hold(&self, hold: PrefixHold) -> Result<HoldRelease, StoreError> {
        release_payment_hold_in(self.0, hold)
            .await
            .map_err(StoreError::new)
    }
}

/// Use [`FaultPosture::Closed`] when the claim ledger cannot answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultPosture {
    /// Compatibility for one release only. Every door must use `Closed`.
    #[deprecated(note = "every door fails closed: use FaultPosture::Closed")]
    Open,
    /// Refuse with a retryable 503, retaining the quote.
    Closed,
}

/// A custom door's pre-wallet prefix decision. The host signs refusal bodies.
#[derive(Debug, PartialEq)]
pub enum PrefixGate {
    /// The claim was won; wallet processing may begin.
    Proceed,
    /// Return this status and body without a wallet call or refund.
    Refuse {
        status: u16,
        body: serde_json::Value,
        /// Pass these through the signed-response helper.
        headers: Vec<(String, String)>,
    },
    /// Open posture only: the door must log this detail and apply its policy.
    Fault { detail: String },
}

#[allow(deprecated)] // Preserve Open compatibility for one release.
fn prefix_gate_answer(claim: Result<PrefixClaim, String>, posture: FaultPosture) -> PrefixGate {
    let (status, code, description) = match claim {
        Ok(PrefixClaim::Won | PrefixClaim::Retaken) => return PrefixGate::Proceed,
        Ok(PrefixClaim::SameTransaction | PrefixClaim::Unknown) => (409, "ERR_PAYMENT_REPLAYED", "This payment is already being processed or was already used. It is not taken twice. Do not pay again for the same request: ask this service what became of it."),
        Ok(PrefixClaim::OtherTransaction) => (400, "ERR_PAYMENT_INVALID", "Payment rejected: this derivation prefix was already used by another transaction (BRC-105: each prefix pays once). Nothing was internalized for this payment. Do not pay again on this answer: ask this service what became of the payment that used the prefix."),
        Err(detail) if posture == FaultPosture::Open => return PrefixGate::Fault { detail },
        Err(_) => {
            let (status, body, headers) = crate::middleware::payment::payment_unavailable_response();
            return PrefixGate::Refuse { status, body, headers };
        }
    };
    let body = serde_json::json!({ "status": "error", "code": code, "description": description });
    PrefixGate::Refuse {
        status,
        body,
        headers: Vec::new(),
    }
}

/// Every refusal of this gate: its status, its code and its body.
#[cfg(test)]
pub(crate) fn every_error() -> Vec<(u16, &'static str, serde_json::Value)> {
    [
        (Ok(PrefixClaim::SameTransaction), "ERR_PAYMENT_REPLAYED"),
        (Ok(PrefixClaim::Unknown), "ERR_PAYMENT_REPLAYED"),
        (Ok(PrefixClaim::OtherTransaction), "ERR_PAYMENT_INVALID"),
        (Err("why".to_string()), "ERR_PAYMENT_UNAVAILABLE"),
    ]
    .into_iter()
    .map(
        |(claim, code)| match prefix_gate_answer(claim, FaultPosture::Closed) {
            PrefixGate::Refuse { status, body, .. } => (status, code, body),
            _ => unreachable!("a refusal"),
        },
    )
    .collect()
}

/// Claim through `CLAIMS` before any storage handshake, internalize or handler.
/// Use `FaultPosture::Closed`: invalid txids, missing bindings and D1 faults
/// return 503 with `Retry-After: 5`. The quote is kept; no wallet call follows.
/// Pass the body, status and headers through the signed-response helper:
///
/// ```no_run
/// # use bsv_middleware_cloudflare::payment_claims::{payment_prefix_gate, FaultPosture, PrefixGate};
/// # use bsv_middleware_cloudflare::middleware::auth::{sign_json_response, AuthSession};
/// # async fn door(env: &worker::Env, session: &AuthSession) -> bsv_middleware_cloudflare::Result<Option<worker::Response>> {
/// let gate = payment_prefix_gate(env, "prefix", &"a".repeat(64), "agent", FaultPosture::Closed).await;
/// if let PrefixGate::Refuse { status, body, headers } = gate {
///     return Ok(Some(sign_json_response(&body, status, &headers, session)?));
/// }
/// # Ok(None)
/// # }
/// ```
pub async fn payment_prefix_gate(
    env: &Env,
    prefix: &str,
    txid: &str,
    agent: &str,
    posture: FaultPosture,
) -> PrefixGate {
    if let Err(detail) = validate_txid(txid).and_then(|()| check_label(agent, false)) {
        return prefix_gate_answer(Err(detail), posture);
    }
    let result = match env.d1("CLAIMS") {
        Ok(db) => claim_payment_prefix(&db, prefix, txid, agent).await,
        Err(e) => Err(e.to_string()),
    };
    prefix_gate_answer(result, posture)
}

/// [`payment_prefix_gate`]'s answer with the attempt's hold.
#[derive(Debug, PartialEq)]
pub enum HeldGate {
    /// The claim was won or re-taken; wallet processing may begin. Keep the
    /// hold: after a wallet error, [`release_payment_hold`] frees this
    /// attempt and no other; on success, drop it (the binding stays).
    Proceed(PrefixHold),
    /// Return this status and body without a wallet call or refund.
    Refuse {
        status: u16,
        body: serde_json::Value,
        /// Pass these through the signed-response helper.
        headers: Vec<(String, String)>,
    },
}

/// [`payment_prefix_gate`] as one attempt, failing closed: the take writes
/// the attempt's token beside `agent` (`<agent>#<token>`), and `Proceed`
/// hands back its hold. The refusals are the gate's (`FaultPosture::Closed`):
/// a txid that is not 64 lowercase hex characters, a label holding `#` or a
/// control character, a missing binding or a D1 fault answer 503 with
/// `Retry-After: 5`.
///
/// ```no_run
/// # use bsv_middleware_cloudflare::payment_claims::{payment_prefix_gate_hold, release_payment_hold, HeldGate};
/// # use bsv_middleware_cloudflare::middleware::auth::{sign_json_response, AuthSession};
/// # async fn door(env: &worker::Env, session: &AuthSession, txid: &str) -> bsv_middleware_cloudflare::Result<Option<worker::Response>> {
/// let hold = match payment_prefix_gate_hold(env, "prefix", txid, "my-door").await {
///     HeldGate::Proceed(hold) => hold,
///     HeldGate::Refuse { status, body, headers } => {
///         return Ok(Some(sign_json_response(&body, status, &headers, session)?))
///     }
/// };
/// // ... the wallet call; after a wallet error:
/// let _freed = release_payment_hold(env, hold).await;
/// # Ok(None)
/// # }
/// ```
pub async fn payment_prefix_gate_hold(
    env: &Env,
    prefix: &str,
    txid: &str,
    agent: &str,
) -> HeldGate {
    let (token, attempt) = match prepare_take(txid, agent) {
        Ok(prepared) => prepared,
        Err(detail) => return held_gate_answer(Err(detail)),
    };
    let take = match env.d1("CLAIMS") {
        Ok(db) => prefix_batch(&db, prefix, txid, &attempt)
            .await
            .map(|claim| PrefixTake::of(claim, PrefixHold::new(prefix, txid, token))),
        Err(e) => Err(e.to_string()),
    };
    held_gate_answer(take)
}

fn held_gate_answer(take: Result<PrefixTake, String>) -> HeldGate {
    match take {
        Ok(PrefixTake::Held { hold, .. }) => HeldGate::Proceed(hold),
        Ok(PrefixTake::NotHeld(claim)) => {
            refuse(prefix_gate_answer(Ok(claim), FaultPosture::Closed))
        }
        Err(detail) => refuse(prefix_gate_answer(Err(detail), FaultPosture::Closed)),
    }
}

fn refuse(gate: PrefixGate) -> HeldGate {
    match gate {
        PrefixGate::Refuse {
            status,
            body,
            headers,
        } => HeldGate::Refuse {
            status,
            body,
            headers,
        },
        // `NotHeld` is never Won or Retaken, and Closed never answers Fault:
        // fail closed all the same.
        PrefixGate::Proceed | PrefixGate::Fault { .. } => {
            let (status, body, headers) =
                crate::middleware::payment::payment_unavailable_response();
            HeldGate::Refuse {
                status,
                body,
                headers,
            }
        }
    }
}

/// Release the hold [`payment_prefix_gate_hold`] handed back, after a wallet
/// error: `Freed` when this attempt still held the prefix (the same
/// transaction may present it again), `Unchanged` when it did not (released
/// already, or re-taken by another attempt). The binding is kept; no record
/// is deleted.
pub async fn release_payment_hold(env: &Env, hold: PrefixHold) -> Result<HoldRelease, StoreError> {
    let db = env
        .d1("CLAIMS")
        .map_err(|e| StoreError::new(e.to_string()))?;
    release_payment_hold_in(&db, hold)
        .await
        .map_err(StoreError::new)
}

/// Release this transaction's attempt, preserving its permanent binding.
/// Logs a missing binding or release fault; never deletes a record. It
/// frees no row taken with an attempt's token ([`payment_prefix_gate_hold`],
/// [`take_payment_prefix`], the stock door).
#[deprecated(
    since = "0.8.2",
    note = "take with payment_prefix_gate_hold and release with release_payment_hold(env, hold): it frees only that attempt"
)]
pub async fn release_payment_prefix(env: &Env, prefix: &str, txid: &str) {
    #[allow(deprecated)]
    let result = match env.d1("CLAIMS") {
        Ok(db) => D1PrefixStore(&db).release_prefix(prefix, txid).await,
        Err(e) => Err(StoreError::new(e.to_string())),
    };
    if let Err(e) = result {
        worker::console_warn!("payment prefix release failed: {}", e);
    }
}

/// The two releases' statements on SQLite, as [`D1PrefixStore`] sends
/// them on D1: the held row's `agent` read, judged by [`attempt_token_in`],
/// then freed while still held under it.
#[cfg(test)]
mod on_sqlite {
    use super::*;
    use rusqlite::{Connection, OptionalExtension};

    fn held(db: &Connection, prefix: &str, txid: &str) -> Option<Option<String>> {
        db.query_row(PREFIX_HELD_SQL, [prefix, txid], |row| row.get(0))
            .optional()
            .unwrap()
    }

    fn free(db: &Connection, prefix: &str, txid: &str, agent: Option<&str>) -> usize {
        db.execute(PREFIX_FREE_SQL, rusqlite::params![prefix, txid, agent])
            .unwrap()
    }

    /// `D1PrefixStore::release_prefix`: the rows it changed.
    pub(super) fn release_plain(db: &Connection, prefix: &str, txid: &str) -> usize {
        match held(db, prefix, txid) {
            Some(agent) if plain_release_frees(agent.as_deref()) => {
                free(db, prefix, txid, agent.as_deref())
            }
            _ => 0,
        }
    }

    /// `release_payment_hold_in`.
    pub(super) fn release_hold(db: &Connection, hold: PrefixHold) -> HoldRelease {
        let Some(token) = hold.token() else {
            return HoldRelease::Unchanged;
        };
        match held(db, hold.prefix(), hold.txid()) {
            Some(agent) if hold_release_frees(agent.as_deref(), &token) => {
                let changes = free(db, hold.prefix(), hold.txid(), agent.as_deref());
                hold_released(Some(changes)).unwrap()
            }
            _ => HoldRelease::Unchanged,
        }
    }
}

#[cfg(test)]
#[allow(deprecated)] // Exercise the retained Open compatibility.
mod tests {
    use super::*;

    #[tokio::test]
    async fn malformed_txids_fault_before_any_store_call() {
        use wasm_bindgen::JsCast;

        // Null handles panic on native if either entry point reaches a JS store call.
        let db = D1Database::unchecked_from_js(JsValue::NULL);
        let env = Env::unchecked_from_js(JsValue::NULL);
        for txid in [
            "".to_string(),
            "a".repeat(63),
            "a".repeat(65),
            "A".repeat(64),
            "g".repeat(64),
        ] {
            let detail = claim_payment_prefix(&db, "prefix", &txid, "agent")
                .await
                .unwrap_err();
            assert_eq!(detail, "payment txid must be 64 lowercase hex characters");
            assert_eq!(
                payment_prefix_gate(&env, "prefix", &txid, "agent", FaultPosture::Open).await,
                PrefixGate::Fault { detail }
            );
            let PrefixGate::Refuse {
                status,
                body,
                headers,
            } = payment_prefix_gate(&env, "prefix", &txid, "agent", FaultPosture::Closed).await
            else {
                panic!("expected closed-posture refusal");
            };
            assert_eq!(status, 503);
            assert_eq!(headers, vec![("Retry-After".into(), "5".into())]);
            assert_eq!(body["code"], "ERR_PAYMENT_UNAVAILABLE");
            assert_eq!(body["retryable"], true);
            let HeldGate::Refuse { status, body, .. } =
                payment_prefix_gate_hold(&env, "prefix", &txid, "agent").await
            else {
                panic!("expected the held gate's refusal");
            };
            assert_eq!(
                (status, body["code"].as_str()),
                (503, Some("ERR_PAYMENT_UNAVAILABLE"))
            );
            assert!(take_payment_prefix(&db, "prefix", &txid, "agent")
                .await
                .is_err());
        }
        let txid = "0123456789abcdef".repeat(4);
        assert!(validate_txid(&txid).is_ok());
        // A label holding the separator faults before any store call too.
        let HeldGate::Refuse { status, .. } =
            payment_prefix_gate_hold(&env, "prefix", &txid, "a#b").await
        else {
            panic!("expected the held gate's refusal");
        };
        assert_eq!(status, 503);
        assert!(take_payment_prefix(&db, "prefix", &txid, "a#b")
            .await
            .is_err());
    }

    #[test]
    fn test_claim_is_won_only_by_an_inserted_row() {
        assert!(claim_won(Some(1)));
        assert!(!claim_won(Some(0)), "ignored insert = already claimed");
        assert!(!claim_won(None), "no row count = not won (fail closed)");
    }

    #[test]
    fn test_statements_target_the_documented_table() {
        assert!(PAYMENT_CLAIMS_SCHEMA.contains("payment_claims"));
        assert!(PAYMENT_CLAIMS_SCHEMA.contains("nonce TEXT PRIMARY KEY"));
        assert!(CLAIM_SQL.starts_with("INSERT OR IGNORE INTO payment_claims"));
        assert!(RELEASE_SQL.starts_with("DELETE FROM payment_claims"));
    }
    #[test]
    fn the_claims_sql_on_sqlite() {
        use rusqlite::{Connection, OptionalExtension};
        fn claim(db: &mut Connection, prefix: &str, txid: &str) -> PrefixClaim {
            claim_as(db, prefix, txid, "agent")
        }
        fn claim_as(db: &mut Connection, prefix: &str, txid: &str, agent: &str) -> PrefixClaim {
            let batch = db.transaction().unwrap();
            let existed = batch
                .query_row(PREFIX_READ_SQL, [prefix], |_| Ok(()))
                .optional()
                .unwrap()
                .is_some();
            let changes = batch
                .execute(PREFIX_CLAIM_SQL, [prefix, agent, txid])
                .unwrap();
            let row = batch
                .query_row(PREFIX_READ_SQL, [prefix], |row| {
                    Ok(PrefixRow { txid: row.get(0)? })
                })
                .optional()
                .unwrap();
            let result = classify_prefix(Some(changes), existed, row, txid).unwrap();
            batch.commit().unwrap();
            result
        }
        fn exercise(db: &mut Connection) {
            assert_eq!(claim(db, "p", "a"), PrefixClaim::Won);
            assert_eq!(claim(db, "p", "a"), PrefixClaim::SameTransaction);
            assert_eq!(claim(db, "p", "b"), PrefixClaim::OtherTransaction);
            assert_eq!(on_sqlite::release_plain(db, "p", "b"), 0);
            assert_eq!(claim(db, "p", "a"), PrefixClaim::SameTransaction);
            assert_eq!(on_sqlite::release_plain(db, "p", "a"), 1);
            assert_eq!(claim(db, "p", "b"), PrefixClaim::OtherTransaction);
            assert_eq!(db.execute(RELEASE_SQL, ["p"]).unwrap(), 0);
            assert_eq!(claim(db, "p", "a"), PrefixClaim::Retaken);
            assert_eq!(claim(db, "p", "a"), PrefixClaim::SameTransaction);
            assert_eq!(db.execute(CLAIM_SQL, ["refund:key", "agent"]).unwrap(), 1);
            assert_eq!(db.execute(RELEASE_SQL, ["refund:key"]).unwrap(), 1);
            assert_eq!(db.execute(CLAIM_SQL, ["refund:key", "agent"]).unwrap(), 1);
        }
        let mut fresh = Connection::open_in_memory().unwrap();
        fresh.execute_batch(PAYMENT_CLAIMS_SCHEMA).unwrap();
        exercise(&mut fresh);
        let mut migrated = Connection::open_in_memory().unwrap();
        migrated.execute_batch("CREATE TABLE payment_claims (nonce TEXT PRIMARY KEY, agent TEXT, created_at INTEGER)").unwrap();
        migrated
            .execute(CLAIM_SQL, ["legacy", "old-agent"])
            .unwrap();
        for sql in PAYMENT_CLAIMS_MIGRATION {
            migrated.execute_batch(sql).unwrap();
        }
        assert_eq!(claim(&mut migrated, "legacy", "a"), PrefixClaim::Unknown);
        assert_eq!(on_sqlite::release_plain(&migrated, "legacy", "a"), 0);
        assert_eq!(claim(&mut migrated, "legacy", "b"), PrefixClaim::Unknown);
        exercise(&mut migrated);
        // Fold: a re-take keeps the first claim's created_at and records the
        // re-taking attempt's agent.
        migrated
            .execute(
                "UPDATE payment_claims SET created_at = 7 WHERE nonce = 'p'",
                [],
            )
            .unwrap();
        assert_eq!(on_sqlite::release_plain(&migrated, "p", "a"), 1);
        assert_eq!(
            claim_as(&mut migrated, "p", "a", "new-agent"),
            PrefixClaim::Retaken
        );
        let (agent, created): (String, i64) = migrated
            .query_row(
                "SELECT agent, created_at FROM payment_claims WHERE nonce = 'p'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((agent.as_str(), created), ("new-agent", 7));
        // Fold: the migration is not idempotent; a second run fails loudly.
        assert!(migrated.execute_batch(PAYMENT_CLAIMS_MIGRATION[0]).is_err());
        // Fold: a legacy (txid NULL) prefix row stays deletable by RELEASE_SQL,
        // the transition path of a door still on claim_payment_nonce.
        assert_eq!(migrated.execute(RELEASE_SQL, ["legacy"]).unwrap(), 1);
        // Fold: two connections on one file, the second re-take loses.
        let path = std::env::temp_dir().join(format!("m14-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut one = Connection::open(&path).unwrap();
        one.execute_batch(PAYMENT_CLAIMS_SCHEMA).unwrap();
        assert_eq!(claim(&mut one, "r", "a"), PrefixClaim::Won);
        on_sqlite::release_plain(&one, "r", "a");
        let mut two = Connection::open(&path).unwrap();
        let t1 = one
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .unwrap();
        assert_eq!(
            t1.execute(PREFIX_CLAIM_SQL, ["r", "agent", "a"]).unwrap(),
            1
        );
        two.busy_timeout(std::time::Duration::from_millis(50))
            .unwrap();
        assert!(
            two.execute(PREFIX_CLAIM_SQL, ["r", "agent", "a"]).is_err(),
            "writer locked out"
        );
        t1.commit().unwrap();
        assert_eq!(claim(&mut two, "r", "a"), PrefixClaim::SameTransaction);
        let _ = std::fs::remove_file(&path);
        assert_eq!(
            classify_prefix(
                None,
                true,
                Some(PrefixRow {
                    txid: Some("a".into())
                }),
                "a"
            )
            .unwrap(),
            PrefixClaim::SameTransaction
        );
        assert!(classify_prefix(None, false, None, "a").is_err());
    }

    /// The D1 statements on SQLite: a take writes `<label>#<token>`, the
    /// release of a hold frees only that attempt and says whether a row
    /// changed, the release with no token frees no row taken with one, and
    /// the plain nonce claim writes `agent` as given and never rewrites a
    /// row it did not take.
    #[test]
    fn a_release_frees_only_the_attempt_that_took_the_claim_on_d1_statements() {
        use rusqlite::{Connection, OptionalExtension};
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(PAYMENT_CLAIMS_SCHEMA).unwrap();
        let txid = "ab".repeat(32);
        let take = |label: &str| {
            let (token, agent) = prepare_take(&txid, label).unwrap();
            let existed = db
                .query_row(PREFIX_READ_SQL, ["p"], |_| Ok(()))
                .optional()
                .unwrap()
                .is_some();
            let changes = db
                .execute(PREFIX_CLAIM_SQL, ["p", agent.as_str(), txid.as_str()])
                .unwrap();
            let row = db
                .query_row(PREFIX_READ_SQL, ["p"], |r| {
                    Ok(PrefixRow { txid: r.get(0)? })
                })
                .optional()
                .unwrap();
            let claim = classify_prefix(Some(changes), existed, row, &txid).unwrap();
            PrefixTake::of(claim, PrefixHold::new("p", txid.as_str(), token))
        };
        let release = |hold: PrefixHold| on_sqlite::release_hold(&db, hold);
        let agent = || -> String {
            db.query_row(
                "SELECT agent FROM payment_claims WHERE nonce = 'p'",
                [],
                |r| r.get(0),
            )
            .unwrap()
        };
        let PrefixTake::Held { claim, hold: first } = take("door") else {
            panic!("a fresh take holds")
        };
        assert_eq!(claim, PrefixClaim::Won);
        assert_eq!(agent(), format!("door#{}", first.token().unwrap().to_hex()));
        let first_token = first.token().unwrap();
        // The release with no token frees no row taken with one.
        assert_eq!(on_sqlite::release_plain(&db, "p", txid.as_str()), 0);
        assert_eq!(release(first), HoldRelease::Freed);
        let PrefixTake::Held {
            claim,
            hold: second,
        } = take("door")
        else {
            panic!("the re-take holds")
        };
        assert_eq!(claim, PrefixClaim::Retaken);
        assert_eq!(
            agent(),
            format!("door#{}", second.token().unwrap().to_hex())
        );
        // The first attempt's release again, after the re-take: nothing.
        assert_eq!(
            release(PrefixHold::new("p", txid.as_str(), first_token)),
            HoldRelease::Unchanged
        );
        assert_eq!(take("door").claim(), PrefixClaim::SameTransaction);
        let second_token = second.token().unwrap();
        assert_eq!(release(second), HoldRelease::Freed);
        assert_eq!(
            release(PrefixHold::new("p", txid.as_str(), second_token)),
            HoldRelease::Unchanged,
            "a doubled release"
        );
        // A label holding the separator is refused before any store call.
        assert!(prepare_take(&txid, "a#b").unwrap_err().contains("'#'"));
        assert_eq!(
            hold_released(None).unwrap_err(),
            "prefix release returned no change count"
        );

        // The plain nonce claim: `agent` as its caller gives it, never
        // rewritten by a take, a re-take or a release of the prefix's.
        assert_eq!(db.execute(CLAIM_SQL, ["k", "host:state#1"]).unwrap(), 1);
        assert_eq!(db.execute(CLAIM_SQL, ["k", "other"]).unwrap(), 0);
        let (_, attempt) = prepare_take(&txid, "door").unwrap();
        assert_eq!(
            db.execute(PREFIX_CLAIM_SQL, ["k", attempt.as_str(), txid.as_str()])
                .unwrap(),
            0
        );
        assert_eq!(on_sqlite::release_plain(&db, "k", txid.as_str()), 0);
        let (nonce, kept): (String, String) = db
            .query_row(
                "SELECT nonce, agent FROM payment_claims WHERE nonce = 'k'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((nonce.as_str(), kept.as_str()), ("k", "host:state#1"));
        // A row taken with no token is freed by the release with no token;
        // a row whose `agent` reads as carrying a token is not
        // (no take writes one from a host's label: `check_label`).
        assert_eq!(
            db.execute(PREFIX_CLAIM_SQL, ["q", "plain", txid.as_str()])
                .unwrap(),
            1
        );
        assert_eq!(on_sqlite::release_plain(&db, "q", txid.as_str()), 1);
        let shaped = format!("x#{}", "0".repeat(32));
        assert_eq!(
            db.execute(PREFIX_CLAIM_SQL, ["s", shaped.as_str(), txid.as_str()])
                .unwrap(),
            1
        );
        assert_eq!(on_sqlite::release_plain(&db, "s", txid.as_str()), 0);
    }

    /// One rule tells a label from a token: the last 33 characters `#`
    /// and 32 lowercase hex characters.
    #[test]
    fn one_rule_tells_a_token_from_a_label() {
        let token = AttemptToken::random().unwrap();
        let hex = token.to_hex();
        for (agent, carries) in [
            (format!("door#{hex}"), Some(hex.as_str())),
            (format!("#{hex}"), Some(hex.as_str())),
            (format!("a#b#{hex}"), Some(hex.as_str())),
            (format!("\u{e9}#{hex}"), Some(hex.as_str())),
            (hex.clone(), None),
            (format!("door#{}", hex.to_uppercase()), None),
            (format!("door#{}", &hex[1..]), None),
            (format!("door#{hex}0"), None),
            (format!("door{hex}"), None),
            ("door".to_string(), None),
            (String::new(), None),
            ("\u{e9}".repeat(20), None),
        ] {
            assert_eq!(attempt_token_in(&agent), carries, "{agent:?}");
        }
        assert!(hold_release_frees(Some(&format!("door#{hex}")), &token));
        assert!(!hold_release_frees(Some("door"), &token));
        assert!(!hold_release_frees(None, &token));
        assert!(plain_release_frees(Some("door")) && plain_release_frees(None));
        assert!(!plain_release_frees(Some(&format!("door#{hex}"))));
    }

    /// A label read as carrying a token, holding a control character, or
    /// (where the take writes a token) holding `#`, is refused at every take
    /// that writes a prefix row, before any store call; the plain nonce
    /// claim is not a prefix take and keeps `agent` as given.
    #[tokio::test]
    async fn a_label_read_as_carrying_a_token_is_refused_at_every_take() {
        use wasm_bindgen::JsCast;
        // Null handles panic on native if any entry point reaches a JS store call.
        let db = D1Database::unchecked_from_js(JsValue::NULL);
        let env = Env::unchecked_from_js(JsValue::NULL);
        let txid = "ab".repeat(32);
        let shaped = format!("door#{}", "0".repeat(32));
        for (label, plain_refused) in [
            (shaped.as_str(), true),
            ("door\0x", true),
            ("door\nx", true),
            ("door#x", false),
        ] {
            let why = take_payment_prefix(&db, "p", &txid, label)
                .await
                .unwrap_err();
            assert!(why.starts_with("the agent label must not"), "{why}");
            assert!(matches!(
                payment_prefix_gate_hold(&env, "p", &txid, label).await,
                HeldGate::Refuse { status: 503, .. }
            ));
            if plain_refused {
                let why = claim_payment_prefix(&db, "p", &txid, label)
                    .await
                    .unwrap_err();
                assert!(why.starts_with("the agent label must not"), "{why}");
                assert_eq!(
                    payment_prefix_gate(&env, "p", &txid, label, FaultPosture::Open).await,
                    PrefixGate::Fault { detail: why }
                );
                assert!(matches!(
                    payment_prefix_gate(&env, "p", &txid, label, FaultPosture::Closed).await,
                    PrefixGate::Refuse { status: 503, .. }
                ));
                let store = D1PrefixStore(&db);
                assert!(store.claim_prefix("p", &txid, label).await.is_err());
            } else {
                assert_eq!(check_label(label, false), Ok(()));
            }
        }
        assert!(check_label(&shaped, false)
            .unwrap_err()
            .contains("read as carrying an attempt token"));
    }

    /// On the D1 statements: a label the rule reads as carrying a token is
    /// refused at the take, so no plain prefix row can be one the release
    /// with no token does not free; every label the take admits, `#`
    /// elsewhere included, is freed by that release; and the release
    /// changes nothing on a row already released.
    #[test]
    fn the_release_with_no_token_frees_every_row_a_plain_take_can_write() {
        use rusqlite::Connection;
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(PAYMENT_CLAIMS_SCHEMA).unwrap();
        let txid = "ab".repeat(32);
        let shaped = format!("door#{}", "0".repeat(32));
        assert!(check_label(&shaped, false).is_err());
        // A plain row whose label holds `#` elsewhere is freed.
        for label in ["host#1", "a#b", "door"] {
            assert_eq!(check_label(label, false), Ok(()));
            db.execute(PREFIX_CLAIM_SQL, [label, label, txid.as_str()])
                .unwrap();
            assert_eq!(on_sqlite::release_plain(&db, label, &txid), 1, "{label}");
            // Already released: no row changes; the release answers `()`
            // either way.
            assert_eq!(on_sqlite::release_plain(&db, label, &txid), 0, "{label}");
        }
    }

    #[test]
    fn the_held_gate_answers() {
        let txid = "ab".repeat(32);
        let token = AttemptToken::random().unwrap();
        assert_eq!(
            held_gate_answer(Ok(PrefixTake::of(
                PrefixClaim::Retaken,
                PrefixHold::new("p", txid.as_str(), token)
            ))),
            HeldGate::Proceed(PrefixHold::new("p", txid.as_str(), token))
        );
        for (take, status, code) in [
            (
                Ok(PrefixTake::NotHeld(PrefixClaim::SameTransaction)),
                409,
                "ERR_PAYMENT_REPLAYED",
            ),
            (
                Ok(PrefixTake::NotHeld(PrefixClaim::Unknown)),
                409,
                "ERR_PAYMENT_REPLAYED",
            ),
            (
                Ok(PrefixTake::NotHeld(PrefixClaim::OtherTransaction)),
                400,
                "ERR_PAYMENT_INVALID",
            ),
            (
                Ok(PrefixTake::NotHeld(PrefixClaim::Won)),
                503,
                "ERR_PAYMENT_UNAVAILABLE",
            ),
            (
                Err("private-fault-detail".to_string()),
                503,
                "ERR_PAYMENT_UNAVAILABLE",
            ),
        ] {
            let HeldGate::Refuse {
                status: got, body, ..
            } = held_gate_answer(take)
            else {
                panic!("expected a refusal")
            };
            assert_eq!((got, body["code"].as_str()), (status, Some(code)));
            assert!(!body.to_string().contains("private"));
        }
    }

    #[test]
    fn payment_prefix_gate_answers() {
        assert_eq!(
            prefix_gate_answer(Ok(PrefixClaim::Won), FaultPosture::Closed),
            PrefixGate::Proceed
        );
        assert_eq!(
            prefix_gate_answer(Ok(PrefixClaim::Retaken), FaultPosture::Closed),
            PrefixGate::Proceed
        );
        for (claim, status, code) in [
            (
                Ok(PrefixClaim::SameTransaction),
                409,
                "ERR_PAYMENT_REPLAYED",
            ),
            (Ok(PrefixClaim::Unknown), 409, "ERR_PAYMENT_REPLAYED"),
            (
                Ok(PrefixClaim::OtherTransaction),
                400,
                "ERR_PAYMENT_INVALID",
            ),
            (
                Err("private-txid-and-fault-detail".into()),
                503,
                "ERR_PAYMENT_UNAVAILABLE",
            ),
        ] {
            let PrefixGate::Refuse {
                status: actual,
                body,
                headers,
            } = prefix_gate_answer(claim, FaultPosture::Closed)
            else {
                panic!("expected refusal")
            };
            assert_eq!(actual, status);
            assert_eq!(body["code"], code);
            assert!(!body.to_string().contains("txid"));
            assert!(!body.to_string().contains("private"));
            assert!(body.get("transaction").is_none());
            if status == 409 {
                assert_eq!(body["description"], "This payment is already being processed or was already used. It is not taken twice. Do not pay again for the same request: ask this service what became of it.");
            }
            if code == "ERR_PAYMENT_INVALID" {
                assert!(!body.to_string().contains("fresh quote"), "{body}");
            }
            if status == 503 {
                assert_eq!(body["retryable"], true);
                assert_eq!(headers, vec![("Retry-After".into(), "5".into())]);
                assert!(body["description"]
                    .as_str()
                    .unwrap()
                    .contains("Retry the same payment."));
            }
        }
        assert_eq!(
            prefix_gate_answer(Err("detail".into()), FaultPosture::Open),
            PrefixGate::Fault {
                detail: "detail".into()
            }
        );
    }
}

/// The conformance kit (`bsv_middleware_core::store::conformance`) against
/// the statements [`D1PrefixStore`] and [`D1ClaimStore`] send, on SQLite:
/// one upsert between its two classifying reads in one transaction, as one D1 batch.
/// Each call awaits before and after its batch, as a D1 call does.
#[cfg(test)]
#[allow(deprecated)] // `release_prefix`, the release with no attempt, held to its rule.
mod conformance_on_sqlite {
    use super::*;
    use bsv_middleware_core::store::conformance;
    use bsv_middleware_core::ClaimStore;
    use rusqlite::{Connection, OptionalExtension};
    use std::cell::{Cell, RefCell};
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct YieldOnce(bool);

    impl Future for YieldOnce {
        type Output = ();
        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            if std::mem::replace(&mut self.0, true) {
                Poll::Ready(())
            } else {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }

    /// One D1 database: a SQLite connection, a fault switch (every call
    /// answers `Err` while it is on, as a D1 error does).
    struct Sqlite {
        db: RefCell<Connection>,
        fail: Cell<bool>,
    }

    impl Sqlite {
        fn new() -> Self {
            let db = Connection::open_in_memory().unwrap();
            db.execute_batch(PAYMENT_CLAIMS_SCHEMA).unwrap();
            Sqlite {
                db: RefCell::new(db),
                fail: Cell::new(false),
            }
        }

        fn fault(&self) -> Result<(), StoreError> {
            if self.fail.get() {
                Err(StoreError::new("D1_ERROR: injected"))
            } else {
                Ok(())
            }
        }
    }

    /// `D1PrefixStore`'s claim: its txid guard, then `PREFIX_CLAIM_SQL` and
    /// `PREFIX_READ_SQL` in one transaction, classified by `classify_prefix`.
    struct PrefixOnSqlite<'a>(&'a Sqlite);

    impl PaymentPrefixStore for PrefixOnSqlite<'_> {
        async fn claim_prefix(
            &self,
            prefix: &str,
            txid: &str,
            agent: &str,
        ) -> Result<PrefixClaim, StoreError> {
            validate_txid(txid).map_err(StoreError::new)?;
            YieldOnce(false).await;
            self.0.fault()?;
            let result = {
                let mut db = self.0.db.borrow_mut();
                let batch = db.transaction().unwrap();
                let existed = batch
                    .query_row(PREFIX_READ_SQL, [prefix], |_| Ok(()))
                    .optional()
                    .unwrap()
                    .is_some();
                let changes = batch
                    .execute(PREFIX_CLAIM_SQL, [prefix, agent, txid])
                    .unwrap();
                let row = batch
                    .query_row(PREFIX_READ_SQL, [prefix], |row| {
                        Ok(PrefixRow { txid: row.get(0)? })
                    })
                    .optional()
                    .unwrap();
                batch.commit().unwrap();
                classify_prefix(Some(changes), existed, row, txid)
            };
            YieldOnce(false).await;
            result.map_err(StoreError::new)
        }

        async fn release_prefix(&self, prefix: &str, txid: &str) -> Result<(), StoreError> {
            YieldOnce(false).await;
            self.0.fault()?;
            super::on_sqlite::release_plain(&self.0.db.borrow(), prefix, txid);
            YieldOnce(false).await;
            Ok(())
        }

        /// `take_payment_prefix`: its checks, then the claim's batch with
        /// `<label>#<token>`.
        async fn take_prefix(
            &self,
            prefix: &str,
            txid: &str,
            agent: &str,
        ) -> Result<PrefixTake, StoreError> {
            let (token, attempt) = prepare_take(txid, agent).map_err(StoreError::new)?;
            let claim = self.claim_prefix(prefix, txid, &attempt).await?;
            Ok(PrefixTake::of(claim, PrefixHold::new(prefix, txid, token)))
        }

        /// `release_payment_hold_in`: its two statements, its count.
        async fn release_hold(&self, hold: PrefixHold) -> Result<HoldRelease, StoreError> {
            YieldOnce(false).await;
            self.0.fault()?;
            let released = super::on_sqlite::release_hold(&self.0.db.borrow(), hold);
            YieldOnce(false).await;
            Ok(released)
        }
    }

    /// `D1ClaimStore`: `CLAIM_SQL` won by an inserted row, `RELEASE_SQL`.
    struct ClaimOnSqlite<'a>(&'a Sqlite);

    impl ClaimStore for ClaimOnSqlite<'_> {
        async fn claim(&self, key: &str, agent: &str) -> Result<bool, StoreError> {
            YieldOnce(false).await;
            self.0.fault()?;
            let changes = self.0.db.borrow().execute(CLAIM_SQL, [key, agent]).unwrap();
            YieldOnce(false).await;
            Ok(claim_won(Some(changes)))
        }

        async fn release(&self, key: &str) -> Result<(), StoreError> {
            YieldOnce(false).await;
            self.0.fault()?;
            self.0.db.borrow().execute(RELEASE_SQL, [key]).unwrap();
            Ok(())
        }
    }

    /// The same table read by one statement and written by another, with an
    /// await between them.
    struct ReadThenWriteOnSqlite<'a>(&'a Sqlite);

    impl PaymentPrefixStore for ReadThenWriteOnSqlite<'_> {
        async fn claim_prefix(
            &self,
            prefix: &str,
            txid: &str,
            agent: &str,
        ) -> Result<PrefixClaim, StoreError> {
            let row = self
                .0
                .db
                .borrow()
                .query_row(PREFIX_READ_SQL, [prefix], |row| {
                    row.get::<_, Option<String>>(0)
                })
                .optional()
                .unwrap();
            YieldOnce(false).await;
            match row {
                Some(Some(bound)) if bound == txid => Ok(PrefixClaim::SameTransaction),
                Some(Some(_)) => Ok(PrefixClaim::OtherTransaction),
                Some(None) => Ok(PrefixClaim::Unknown),
                None => {
                    self.0
                        .db
                        .borrow()
                        .execute(
                            "INSERT OR REPLACE INTO payment_claims (nonce, agent, txid) VALUES (?1, ?2, ?3)",
                            [prefix, agent, txid],
                        )
                        .unwrap();
                    Ok(PrefixClaim::Won)
                }
            }
        }

        async fn release_prefix(&self, _prefix: &str, _txid: &str) -> Result<(), StoreError> {
            Ok(())
        }
    }

    #[test]
    fn d1_prefix_store_statements_keep_every_law() {
        let db = Sqlite::new();
        let store = PrefixOnSqlite(&db);
        let fail = |on: bool| db.fail.set(on);
        let seed: &conformance::LegacySeeder<'_> = &|prefix: String| {
            let db = &db;
            Box::pin(async move {
                db.db
                    .borrow()
                    .execute(CLAIM_SQL, [prefix.as_str(), "legacy"])
                    .map(|_| ())
                    .map_err(|e| StoreError::new(e.to_string()))
            })
        };
        let report = conformance::block_on(
            conformance::prefix_store(&store, "d1")
                .fault(&fail)
                .legacy(seed)
                .run(),
        )
        .unwrap();
        assert!(report.skipped.is_empty(), "{report:?}");
        let sizes = conformance::SIZES.len();
        assert_eq!(report.checked.len(), 6 * sizes + 3);
        assert_eq!(
            report.checked.last(),
            Some(&(conformance::LAW_PREFIX_ATTEMPT, 1))
        );
    }

    #[test]
    fn d1_claim_store_statements_keep_every_law() {
        let db = Sqlite::new();
        let store = ClaimOnSqlite(&db);
        let fail = |on: bool| db.fail.set(on);
        let report =
            conformance::block_on(conformance::claim_store(&store, "d1").fault(&fail).run())
                .unwrap();
        assert!(report.skipped.is_empty(), "{report:?}");
        let sizes = conformance::SIZES.len();
        assert_eq!(report.checked.len(), 5 * sizes + 1);
    }

    #[test]
    fn the_same_table_read_then_written_breaks_the_concurrent_laws() {
        for &n in conformance::SIZES {
            let db = Sqlite::new();
            let store = ReadThenWriteOnSqlite(&db);
            let v = conformance::block_on(conformance::prefix_one_transaction(&store, "kv", n))
                .unwrap_err();
            assert!(v.detail.contains(&format!("answered {n}")), "{v}");
            let v = conformance::block_on(conformance::prefix_many_transactions(&store, "kv", n))
                .unwrap_err();
            assert!(v.detail.contains(&format!("answered {n}")), "{v}");
        }
    }
}
