//! The Durable Object session backend (2026-09-10).
//!
//! # Why
//!
//! The KV backend does a KV read (`get_session`) and a KV read + WRITE
//! (`try_consume_nonce`) on EVERY authenticated request: `auth_ms` p50 404 ms /
//! p90 528 ms measured on the LOW relay in production. KV is eventually
//! consistent and slow to write; the replay guard is a put-if-absent that KV
//! cannot even make atomic.
//!
//! # What
//!
//! One Durable Object per SESSION NONCE (`AuthSessionStore`, keyed by
//! `id_from_name(session_nonce)`): the session record and the consumed
//! per-request nonces live in ONE strongly consistent, in-memory object with
//! transactional storage behind it. The two hot-path questions the middleware
//! asks per request — "is this session live, and this identity's?" and "has
//! this request nonce been seen?" — are answered by the SAME object in ONE
//! call, once the request's signature has verified: the object reads the call,
//! then loads, judges and stores its cell with nothing between, so of two uses
//! of one nonce that arrive together one is taken, and a session that ends at
//! any moment leaves no request served twice. A request costs one same-colo DO
//! round trip (~ms) and no KV write. Cloudflare KV stays the COLD path: the
//! identity → session index
//! (the handshake writes it; the no-session-nonce lookup reads it), the cold
//! copy a DO miss falls back to (a session minted under the KV backend before
//! a rollout is taken into its object on first sight, for the rest of its own
//! life; one the object has held is never taken again). Payment prefixes
//! require a separate PaymentPrefixStore and never route through this backend.
//!
//! The reference (`auth-express-middleware`) keeps sessions in process memory;
//! a Durable Object is that memory's durable, single-writer equivalent. The
//! wire (BRC-103/104) is untouched; only the server's storage moved.
//!
//! # Adopting it
//!
//! ```toml
//! [[durable_objects.bindings]]
//! name = "AUTH_SESSION_STORE"
//! class_name = "AuthSessionStore"
//! [[migrations]]
//! tag = "vN-auth-session-store"
//! new_classes = ["AuthSessionStore"]
//! ```
//!
//! ```rust,ignore
//! pub use bsv_middleware_cloudflare::AuthSessionStore; // exports the DO class from your worker
//! let result = process_auth_do(req, &env, &options, "AUTH_SESSION_STORE").await?;
//! ```
//!
//! The pure state machine (`SessionCell`) and the scope routing are unit-pinned;
//! the object and the client are thin shells over them.

use crate::error::{AuthCloudflareError, Result};
use crate::middleware::session_lane::{hex32, HttpCall, LaneRecord, Refusal, LANE_IDLE_MS};
use crate::storage::kv_session::KvSessionStorage;
use crate::storage::session_storage::{LaneVerdict, LaneVerifyAsk, RequestUse, SessionStorage};
use crate::types::{current_time_ms, StoredSession};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use worker::*;

/// A consumed nonce outlives its request by at least this long when the
/// caller passes no TTL (the KV backend's floor is the same 60 s).
pub const NONCE_MIN_TTL_SECONDS: u64 = 60;
/// The most nonces one session cell remembers (≈ 64 KiB of a 128 KiB value at
/// 44-char nonces); beyond it the earliest-expiring generation is evicted.
pub const CONSUMED_CAP: usize = 1_024;
/// The most bytes one session's stored cell holds, counted as its JSON text:
/// 120 KiB, under the Durable Object's 128 KiB for one value. A session with
/// [`CONSUMED_CAP`] nonces at the longest the auth door takes (64 bytes, 88
/// characters) is about 105 KiB.
pub const CELL_BYTES_LIMIT: usize = 120 * 1024;
/// How long past its session's end an object keeps its cell: while it does,
/// it knows the session has ended whatever another machine's clock says.
const KEPT_AFTER_END_MS: u64 = 60_000;

/// What a cell answers of a request's nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NonceUse {
    /// Its first use, now recorded.
    Fresh,
    /// Used before within the session.
    Used,
    /// The cell has no room for it: nothing recorded.
    PastBound,
}

/// The pure state one `AuthSessionStore` holds for ONE session nonce.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SessionCell {
    /// The session record, once a handshake saved it.
    pub session: Option<StoredSession>,
    /// The session's expiry (ms since the epoch); nothing is answered past it.
    // bounded: a millisecond stamp
    pub expires_at_ms: u64,
    /// Consumed per-request nonces → their expiry (ms since the epoch).
    // bounded: the values are millisecond expiries
    pub consumed: HashMap<String, u64>,
    /// Session lane (0.3.4): an object keyed by a LANE id holds the lane here
    /// and never a session; a session object never holds a lane.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lane: Option<LaneRecord>,
}

impl SessionCell {
    /// Whether the cell holds nothing live at `now_ms` (absent or expired).
    pub fn is_expired(&self, now_ms: u64) -> bool {
        (self.session.is_none() && self.lane.is_none()) || now_ms >= self.expires_at_ms
    }

    /// Session lane: store a minted lane; the cell's window becomes the lane's.
    pub fn lane_put(&mut self, lane: LaneRecord) {
        self.expires_at_ms = lane.expires_at_ms;
        self.lane = Some(lane);
    }

    /// Session lane: verify one laned call against the held lane
    /// (`session_lane::LaneRecord::verify_http`; `idle_ms` refreshes the window
    /// on success). An object without a lane, or whose lane's id or identity
    /// differs from the caller's claim, answers `unknown-session` — the id is
    /// the caller's word, the identity the store's.
    pub fn lane_verify(&mut self, ask: &LaneVerifyAsk, now_ms: u64, idle_ms: u64) -> LaneVerdict {
        let refused = |r: Refusal| LaneVerdict {
            ok: false,
            reason: Some(r.as_str().to_string()),
            identity: None,
            key: None,
        };
        let Some(lane) = self.lane.as_mut() else {
            return refused(Refusal::UnknownSession);
        };
        if !lane.id.eq_ignore_ascii_case(&ask.id)
            || !lane.identity.eq_ignore_ascii_case(&ask.identity)
        {
            return refused(Refusal::UnknownSession);
        }
        let Some(digest) = hex32(&ask.body_sha256) else {
            return refused(Refusal::Malformed);
        };
        let call = HttpCall {
            h: ask.h,
            method: &ask.method,
            path_and_query: &ask.path_and_query,
            body_digest: &digest,
            mac_hex: &ask.mac,
        };
        match lane.verify_http(&call, now_ms, idle_ms) {
            Ok(()) => {
                let (identity, key) = (lane.identity.clone(), lane.key.clone());
                self.expires_at_ms = lane.expires_at_ms; // the object lives exactly as long as its lane
                LaneVerdict {
                    ok: true,
                    reason: None,
                    identity: Some(identity),
                    key: Some(key),
                }
            }
            Err(r) => refused(r),
        }
    }

    /// The live session, or `None` when absent or expired.
    pub fn get(&self, now_ms: u64) -> Option<&StoredSession> {
        if self.is_expired(now_ms) {
            None
        } else {
            self.session.as_ref()
        }
    }

    /// Save (or update) the session and extend its life by `ttl_seconds` from
    /// `now_ms`. The consumed set is KEPT: an update is the same session, and
    /// every remembered nonce lives at least as long as the session now does
    /// (NEW-3, see `consume`).
    pub fn save(&mut self, session: StoredSession, ttl_seconds: u64, now_ms: u64) {
        let end = now_ms.saturating_add(ttl_seconds.saturating_mul(1000));
        self.hold(session, end, now_ms);
    }

    /// Hold `session` until `end`, and every remembered nonce as long.
    fn hold(&mut self, session: StoredSession, end: u64, now_ms: u64) {
        self.session = Some(session);
        self.expires_at_ms = end;
        let life = self.expires_at_ms;
        for exp in self.consumed.values_mut() {
            if *exp < life {
                *exp = life;
            }
        }
        self.prune(now_ms);
    }

    /// One `PUT /session`, by its kind: whether the cell now holds the
    /// session.
    fn put(&mut self, body: PutBody, now_ms: u64) -> bool {
        match body.kind {
            PutKind::New => self.save(body.session, body.ttl_seconds, now_ms),
            PutKind::Update => {
                if self.get(now_ms).is_none() {
                    return false;
                }
                self.save(body.session, body.ttl_seconds, now_ms);
            }
            PutKind::Adopt => {
                if self.session.is_some() {
                    return self.get(now_ms).is_some();
                }
                let ttl_ms = body.ttl_seconds.saturating_mul(1000);
                let end = body.session.last_update.saturating_add(ttl_ms);
                if now_ms >= end {
                    return false;
                }
                self.hold(body.session, end, now_ms);
            }
        }
        true
    }

    /// The whole of a request's use in one step: the live session, that it is
    /// `identity_key`'s, and the put-if-absent of the nonce. Nothing is
    /// recorded for any answer but [`RequestUse::Fresh`]. A session past half
    /// its life slides with the request that uses it, in the same step.
    pub(crate) fn use_request(
        &mut self,
        identity_key: &str,
        nonce: &str,
        ttl_seconds: Option<u64>,
        now_ms: u64,
    ) -> RequestUse {
        let Some(mut session) = self.get(now_ms).cloned() else {
            return RequestUse::NoSession;
        };
        if let Some(refusal) = RequestUse::refusal(&session, identity_key) {
            return refusal;
        }
        match self.consume_bounded(nonce, ttl_seconds, now_ms) {
            NonceUse::Fresh => {}
            NonceUse::Used => return RequestUse::Used,
            NonceUse::PastBound => return RequestUse::PastBound,
        }
        if let Some(ttl) = ttl_seconds {
            let idle = now_ms.saturating_sub(session.last_update);
            if idle >= ttl.saturating_mul(1000) / 2 {
                session.last_update = now_ms;
                self.save(session.clone(), ttl, now_ms);
            }
        }
        RequestUse::Fresh(session)
    }

    /// Atomic put-if-absent of a per-request nonce: `true` the first time,
    /// `false` on a replay. A consumed nonce is remembered for `ttl_seconds`
    /// (floored at `NONCE_MIN_TTL_SECONDS`) AND for the session's remaining
    /// life — `save` (the sliding touch) extends every remembered nonce with
    /// the session, so a captured signed request never outlives the memory of
    /// its nonce while its session still answers (the 2026-09-14 delta-verify
    /// NEW-3; the KV backend keeps a plain TTL per nonce — a stated divergence
    /// between the two backends, the KV one's residual is the reference's).
    /// Bounded: past `CONSUMED_CAP` nonces the earliest-expiring generation is
    /// evicted (a replay of a request older than that many requests within one
    /// live session is the residual, and the cell stays under the Durable
    /// Object's 128 KiB value cap). Expired ones are pruned first, so a nonce
    /// whose memory lapsed is fresh again.
    ///
    /// `false` too, with nothing recorded, for a nonce that would take the
    /// cell past [`CELL_BYTES_LIMIT`].
    pub fn consume(&mut self, nonce: &str, ttl_seconds: Option<u64>, now_ms: u64) -> bool {
        self.consume_bounded(nonce, ttl_seconds, now_ms) == NonceUse::Fresh
    }

    /// [`Self::consume`], telling a nonce already used from one the cell has
    /// no room for: [`NonceUse::PastBound`] where the cell holding it would be
    /// over [`CELL_BYTES_LIMIT`], the cell then keeping every nonce it held.
    pub(crate) fn consume_bounded(
        &mut self,
        nonce: &str,
        ttl_seconds: Option<u64>,
        now_ms: u64,
    ) -> NonceUse {
        self.prune(now_ms);
        if self.consumed.contains_key(nonce) {
            return NonceUse::Used;
        }
        let ttl = ttl_seconds
            .unwrap_or(NONCE_MIN_TTL_SECONDS)
            .max(NONCE_MIN_TTL_SECONDS);
        let until = now_ms
            .saturating_add(ttl.saturating_mul(1000))
            .max(self.expires_at_ms);
        self.consumed.insert(nonce.to_string(), until);
        let evicted = self.evict_past_cap();
        if self.stored_bytes() > CELL_BYTES_LIMIT {
            self.consumed.remove(nonce);
            self.consumed.extend(evicted);
            return NonceUse::PastBound;
        }
        NonceUse::Fresh
    }

    /// The cell's size as [`CELL_BYTES_LIMIT`] counts it.
    fn stored_bytes(&self) -> usize {
        serde_json::to_vec(self).map_or(usize::MAX, |cell| cell.len())
    }

    /// Keep the consumed set under `CONSUMED_CAP`: the earliest-expiring
    /// entries go first (the oldest generation under the session-life rule).
    /// The entries let go are answered.
    fn evict_past_cap(&mut self) -> Vec<(String, u64)> {
        let mut evicted = Vec::new();
        while self.consumed.len() > CONSUMED_CAP {
            let Some(oldest) = self
                .consumed
                .iter()
                .min_by_key(|(n, exp)| (**exp, (*n).clone()))
                .map(|(n, _)| n.clone())
            else {
                break;
            };
            evicted.extend(self.consumed.remove_entry(&oldest));
        }
        evicted
    }

    /// Forget a consumed nonce (the payment path's release on a failed
    /// verification; symmetric with the KV backend).
    pub fn release(&mut self, nonce: &str) {
        self.consumed.remove(nonce);
    }

    /// Drop every consumed nonce whose memory lapsed.
    pub fn prune(&mut self, now_ms: u64) {
        self.consumed.retain(|_, exp| *exp > now_ms);
    }

    /// Both questions in one step: the live session (if any) AND the
    /// put-if-absent of the request nonce. An absent or expired cell consumes
    /// NOTHING (`(None, false)`): a nonce is only ever burnt against a live
    /// session. Returns whether the nonce was fresh.
    pub fn get_and_consume(
        &mut self,
        nonce: &str,
        ttl_seconds: Option<u64>,
        now_ms: u64,
    ) -> (Option<StoredSession>, bool) {
        // A LANE object (keyed by a lane id) holds no session: a general
        // message whose `your-nonce` names a lane id must consume NOTHING here
        // (the 2026-09-14 gate LOW-4: every such request grew the lane object's
        // consumed map toward the value cap, turning the victim's laned calls
        // 503). Only a live SESSION burns a nonce.
        if self.session.is_none() || self.is_expired(now_ms) {
            return (None, false);
        }
        let fresh = self.consume(nonce, ttl_seconds, now_ms);
        (self.session.clone(), fresh)
    }
}

impl SessionCell {
    /// `POST /session-consume`: the answer and its status. With an identity,
    /// [`Self::use_request`]; without one, [`Self::get_and_consume`].
    fn session_consume(&mut self, body: &UseBody, now_ms: u64) -> (SessionConsumeAnswer, u16) {
        let Some(identity) = &body.identity else {
            let (session, fresh) = self.get_and_consume(&body.nonce, body.ttl_seconds, now_ms);
            return (SessionConsumeAnswer { session, fresh }, 200);
        };
        let held = self.get(now_ms).cloned();
        let (session, fresh, status) =
            match self.use_request(identity, &body.nonce, body.ttl_seconds, now_ms) {
                RequestUse::Fresh(session) => (Some(session), true, 200),
                RequestUse::PastBound => (held, false, 413),
                _ => (held, false, 200),
            };
        (SessionConsumeAnswer { session, fresh }, status)
    }
}

impl SessionConsumeAnswer {
    /// The answer to a request of `identity_key`, as the door reads it.
    fn read(self, identity_key: &str) -> RequestUse {
        match self.session {
            Some(session) => RequestUse::of(session, identity_key, self.fresh),
            None => RequestUse::NoSession,
        }
    }
}

/// Where a nonce scope's put-if-absent lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeRoute {
    /// A session nonce: its own Durable Object.
    Do,
    /// Legacy route variant; no scope routes here since M14.
    Kv,
}

/// Every session nonce scope lives in its Durable Object. Payment prefixes
/// use a separate `PaymentPrefixStore`, never this route.
pub fn route_scope(_scope: &str) -> ScopeRoute {
    ScopeRoute::Do
}

/// `PUT /session` body.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SaveBody {
    pub session: StoredSession,
    // bounded: a TTL in seconds (the configured session TTL)
    pub ttl_seconds: u64,
}

/// What a `PUT /session` does.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum PutKind {
    /// Holds the session a handshake opened.
    #[default]
    New,
    /// Updates the session while it is live, and only then.
    Update,
    /// Takes a session minted in KV, for the rest of its own life (its TTL
    /// from its last update), unless the cell has held a session.
    Adopt,
}

/// [`SaveBody`] with its kind: `PUT /session` as the object reads it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct PutBody {
    session: StoredSession,
    // bounded: a TTL in seconds (the configured session TTL)
    ttl_seconds: u64,
    #[serde(default)]
    kind: PutKind,
}

/// [`NonceBody`] with the identity the request's signature verified under:
/// `POST /session-consume` as the object reads it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct UseBody {
    nonce: String,
    #[serde(default)]
    // bounded: a TTL in seconds (the configured session TTL)
    ttl_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    identity: Option<String>,
}

/// `POST /consume` and `POST /release` body.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NonceBody {
    pub nonce: String,
    #[serde(default)]
    // bounded: a TTL in seconds (the configured session TTL)
    pub ttl_seconds: Option<u64>,
}

/// `PUT /lane` — the minted lane, stored under its id.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LanePutBody {
    pub lane: LaneRecord,
}

/// `POST /lane-verify` — one laned call to judge.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LaneVerifyBody {
    pub ask: LaneVerifyAsk,
    #[serde(default)]
    // bounded: the configured idle window in ms (an hour)
    pub idle_ms: Option<u64>,
}

/// `POST /consume` answer; a nonce the cell has no room for is answered 413.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ConsumeAnswer {
    pub fresh: bool,
}

/// `POST /session-consume` answer: the session and the nonce in one; a nonce
/// the cell has no room for is answered 413.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SessionConsumeAnswer {
    pub session: Option<StoredSession>,
    pub fresh: bool,
}

const CELL_KEY: &str = "cell";
const DO_ORIGIN: &str = "https://auth-session-store";

/// The Durable Object: one per session nonce. Re-export it from the worker
/// crate that binds it (`pub use bsv_middleware_cloudflare::AuthSessionStore;`).
#[durable_object]
pub struct AuthSessionStore {
    state: State,
    #[allow(dead_code)]
    env: Env,
}

impl AuthSessionStore {
    /// The stored cell, or an empty one where none is stored. A read that
    /// fails is a fault, never an empty cell.
    async fn load(&self) -> worker::Result<SessionCell> {
        let cell = self.state.storage().get::<SessionCell>(CELL_KEY).await?;
        Ok(cell.unwrap_or_default())
    }

    async fn store(&self, cell: &SessionCell) -> Result<()> {
        self.state
            .storage()
            .put(CELL_KEY, cell)
            .await
            .map_err(|e| AuthCloudflareError::KvError(format!("auth-session-store put: {e}")))
    }

    /// Garbage collection: an alarm [`KEPT_AFTER_END_MS`] past the session's
    /// expiry deletes the object's storage, so an abandoned session costs
    /// nothing after it.
    async fn arm_gc(&self, expires_at_ms: u64) {
        let _ = self
            .state
            .storage()
            .set_alarm(std::time::Duration::from_millis(
                expires_at_ms
                    .saturating_add(KEPT_AFTER_END_MS)
                    .saturating_sub(Date::now().as_millis())
                    .max(1_000),
            ))
            .await;
    }
}

fn json_status<T: Serialize>(value: &T, status: u16) -> worker::Result<Response> {
    Ok(Response::from_json(value)?.with_status(status))
}

impl DurableObject for AuthSessionStore {
    fn new(state: State, env: Env) -> Self {
        Self { state, env }
    }

    async fn fetch(&self, mut req: Request) -> worker::Result<Response> {
        // The call is read whole FIRST; from the load of the cell to its
        // store nothing else is awaited, so no other call comes between.
        let path = req.path();
        let method = req.method();
        let input = match method {
            Method::Post | Method::Put => req.text().await?,
            _ => String::new(),
        };
        let mut cell = self.load().await?;
        let now = Date::now().as_millis();
        match (method, path.as_str()) {
            (Method::Get, "/session") => json_status(&cell.get(now).cloned(), 200),
            (Method::Put, "/session") => {
                let body: PutBody = serde_json::from_str(&input)?;
                if !cell.put(body, now) {
                    return Ok(Response::empty()?.with_status(410));
                }
                self.store(&cell)
                    .await
                    .map_err(|e| worker::Error::from(e.to_string()))?;
                self.arm_gc(cell.expires_at_ms).await;
                Ok(Response::empty()?.with_status(204))
            }
            (Method::Post, "/session-consume") => {
                let body: UseBody = serde_json::from_str(&input)?;
                let (answer, status) = cell.session_consume(&body, now);
                if answer.fresh {
                    self.store(&cell)
                        .await
                        .map_err(|e| worker::Error::from(e.to_string()))?;
                }
                json_status(&answer, status)
            }
            (Method::Post, "/consume") => {
                let body: NonceBody = serde_json::from_str(&input)?;
                let used = cell.consume_bounded(&body.nonce, body.ttl_seconds, now);
                let fresh = used == NonceUse::Fresh;
                if fresh {
                    self.store(&cell)
                        .await
                        .map_err(|e| worker::Error::from(e.to_string()))?;
                }
                let status = if used == NonceUse::PastBound {
                    413
                } else {
                    200
                };
                json_status(&ConsumeAnswer { fresh }, status)
            }
            (Method::Post, "/release") => {
                let body: NonceBody = serde_json::from_str(&input)?;
                cell.release(&body.nonce);
                self.store(&cell)
                    .await
                    .map_err(|e| worker::Error::from(e.to_string()))?;
                Ok(Response::empty()?.with_status(204))
            }
            (Method::Delete, "/session") => {
                let _ = self.state.storage().delete_all().await;
                Ok(Response::empty()?.with_status(204))
            }
            // Session lane (0.3.4): the object keyed by the LANE id.
            (Method::Put, "/lane") => {
                let body: LanePutBody = serde_json::from_str(&input)?;
                cell.lane_put(body.lane);
                self.store(&cell)
                    .await
                    .map_err(|e| worker::Error::from(e.to_string()))?;
                self.arm_gc(cell.expires_at_ms).await;
                Ok(Response::empty()?.with_status(204))
            }
            (Method::Post, "/lane-verify") => {
                let body: LaneVerifyBody = serde_json::from_str(&input)?;
                let verdict =
                    cell.lane_verify(&body.ask, now, body.idle_ms.unwrap_or(LANE_IDLE_MS));
                if verdict.ok {
                    self.store(&cell)
                        .await
                        .map_err(|e| worker::Error::from(e.to_string()))?;
                }
                json_status(&verdict, 200)
            }
            (Method::Delete, "/lane") => {
                let _ = self.state.storage().delete_all().await;
                Ok(Response::empty()?.with_status(204))
            }
            _ => Ok(Response::error("not found", 404)?),
        }
    }

    async fn alarm(&self) -> worker::Result<Response> {
        let cell = self.load().await?;
        if cell.is_expired(Date::now().as_millis()) {
            let _ = self.state.storage().delete_all().await;
        } else {
            self.arm_gc(cell.expires_at_ms).await;
        }
        Ok(Response::empty()?.with_status(204))
    }
}

/// The client side: a [`SessionStorage`] over the Durable Objects, with the KV
/// backend as the cold path (the identity index, the migration of a KV-minted
/// session, the payment scope).
pub struct DoSessionStorage {
    namespace: ObjectNamespace,
    kv: KvSessionStorage,
    session_ttl_seconds: u64,
}

impl DoSessionStorage {
    pub fn new(namespace: ObjectNamespace, kv: KvSessionStorage, session_ttl_seconds: u64) -> Self {
        Self {
            namespace,
            kv,
            session_ttl_seconds,
        }
    }

    /// Both bindings from the worker's environment: the Durable Object
    /// namespace `do_binding` and the KV namespace `AUTH_SESSIONS`.
    pub fn from_env(env: &Env, do_binding: &str, session_ttl_seconds: u64) -> Result<Self> {
        let namespace = env.durable_object(do_binding).map_err(|e| {
            AuthCloudflareError::ConfigError(format!("{do_binding} Durable Object not bound: {e}"))
        })?;
        let kv = env.kv("AUTH_SESSIONS").map_err(|e| {
            AuthCloudflareError::ConfigError(format!("AUTH_SESSIONS KV not bound: {e}"))
        })?;
        Ok(Self::new(
            namespace,
            KvSessionStorage::new(kv, "auth", session_ttl_seconds),
            session_ttl_seconds,
        ))
    }

    async fn call(
        &self,
        session_nonce: &str,
        method: Method,
        path: &str,
        body: Option<String>,
    ) -> Result<Response> {
        let stub = self
            .namespace
            .id_from_name(session_nonce)
            .and_then(|id| id.get_stub())
            .map_err(|e| AuthCloudflareError::KvError(format!("auth-session-store stub: {e}")))?;
        let mut init = RequestInit::new();
        init.with_method(method);
        if let Some(b) = body {
            let headers = Headers::new();
            headers
                .set("content-type", "application/json")
                .map_err(|e| AuthCloudflareError::KvError(e.to_string()))?;
            init.with_headers(headers);
            init.with_body(Some(wasm_bindgen::JsValue::from_str(&b)));
        }
        let req = Request::new_with_init(&format!("{DO_ORIGIN}{path}"), &init).map_err(|e| {
            AuthCloudflareError::KvError(format!("auth-session-store request: {e}"))
        })?;
        stub.fetch_with_request(req)
            .await
            .map_err(|e| AuthCloudflareError::KvError(format!("auth-session-store fetch: {e}")))
    }

    async fn do_get(&self, session_nonce: &str) -> Result<Option<StoredSession>> {
        let mut resp = self
            .call(session_nonce, Method::Get, "/session", None)
            .await?;
        if resp.status_code() != 200 {
            return Err(AuthCloudflareError::KvError(format!(
                "auth-session-store GET answered {}",
                resp.status_code()
            )));
        }
        resp.json::<Option<StoredSession>>()
            .await
            .map_err(|e| AuthCloudflareError::KvError(format!("auth-session-store GET body: {e}")))
    }

    /// Whether the object holds `session` after a `PUT /session` of `kind`.
    async fn do_put(&self, session: &StoredSession, kind: PutKind) -> Result<bool> {
        let body = serde_json::to_string(&PutBody {
            session: session.clone(),
            ttl_seconds: self.session_ttl_seconds,
            kind,
        })?;
        let resp = self
            .call(&session.session_nonce, Method::Put, "/session", Some(body))
            .await?;
        match resp.status_code() {
            204 => Ok(true),
            410 => Ok(false),
            status => Err(AuthCloudflareError::KvError(format!(
                "auth-session-store PUT answered {status}"
            ))),
        }
    }

    /// `POST /session-consume`: the session and the nonce in the object's one
    /// step. `None` where the cell has no room for the nonce.
    async fn do_session_consume(
        &self,
        session_nonce: &str,
        body: &UseBody,
    ) -> Result<Option<SessionConsumeAnswer>> {
        let body = serde_json::to_string(body)?;
        let mut resp = self
            .call(session_nonce, Method::Post, "/session-consume", Some(body))
            .await?;
        match resp.status_code() {
            200 => {}
            413 => return Ok(None),
            status => {
                return Err(AuthCloudflareError::KvError(format!(
                    "auth-session-store session-consume answered {status}"
                )))
            }
        }
        resp.json().await.map(Some).map_err(|e| {
            AuthCloudflareError::KvError(format!("auth-session-store session-consume body: {e}"))
        })
    }

    /// [`Self::do_session_consume`], with the cold path: a KV-minted session
    /// is taken into its object, once per such session, and the object then
    /// answers as for any other. A migration that fails is a storage fault:
    /// the nonce has no live session to be used in.
    async fn session_consume(
        &self,
        session_nonce: &str,
        body: &UseBody,
    ) -> Result<Option<SessionConsumeAnswer>> {
        let answer = self.do_session_consume(session_nonce, body).await?;
        if answer.as_ref().is_none_or(|a| a.session.is_some()) {
            return Ok(answer);
        }
        let Some(cold) = self.kv.get_session(session_nonce).await? else {
            return Ok(answer);
        };
        if !self.do_put(&cold, PutKind::Adopt).await? {
            return Ok(answer);
        }
        self.do_session_consume(session_nonce, body).await
    }

    /// A session the object does not hold, read from its KV copy: taken into
    /// its object so the next request is hot. `None` when it has ended. A
    /// failed migration is not a failed read: the object still decides every
    /// use of the session.
    async fn adopted(&self, cold: StoredSession) -> Option<StoredSession> {
        match self.do_put(&cold, PutKind::Adopt).await {
            Ok(held) => held.then_some(cold),
            Err(e) => {
                console_warn!(
                    "auth-session-store: migrating a KV session failed (non-fatal): {e:?}"
                );
                Some(cold)
            }
        }
    }
}

#[async_trait(?Send)]
impl SessionStorage for DoSessionStorage {
    async fn get_session(&self, session_nonce: &str) -> Result<Option<StoredSession>> {
        if let Some(s) = self.do_get(session_nonce).await? {
            return Ok(Some(s));
        }
        // The cold path: a session minted under the KV backend (before a
        // rollout, or by a sibling deployment still on KV).
        match self.kv.get_session(session_nonce).await? {
            Some(cold) => Ok(self.adopted(cold).await),
            None => Ok(None),
        }
    }

    async fn get_session_by_identity(
        &self,
        identity_key_hex: &str,
    ) -> Result<Option<StoredSession>> {
        // The identity → session index lives in KV (written by save_session);
        // the object holds the fresher record.
        match self.kv.get_session_by_identity(identity_key_hex).await? {
            Some(cold) => match self.do_get(&cold.session_nonce).await? {
                Some(held) => Ok(Some(held)),
                None => Ok(self.adopted(cold).await),
            },
            None => Ok(None),
        }
    }

    async fn save_session(&self, session: &StoredSession) -> Result<()> {
        self.do_put(session, PutKind::New).await?;
        // The handshake's ONE cold write: the identity index + the cold copy.
        self.kv.save_session(session).await
    }

    async fn update_session(&self, session: &StoredSession) -> Result<()> {
        // An update never reaches KV, and never brings back a session that
        // has ended.
        if self.do_put(session, PutKind::Update).await? {
            Ok(())
        } else {
            Err(AuthCloudflareError::SessionNotFound(
                session.session_nonce.clone(),
            ))
        }
    }

    async fn try_consume_nonce(
        &self,
        scope: &str,
        nonce: &str,
        ttl_seconds: Option<u64>,
    ) -> Result<bool> {
        match route_scope(scope) {
            ScopeRoute::Kv => unreachable!("nonce scopes use Durable Objects"),
            ScopeRoute::Do => {
                let body = serde_json::to_string(&NonceBody {
                    nonce: nonce.to_string(),
                    ttl_seconds,
                })?;
                let mut resp = self
                    .call(scope, Method::Post, "/consume", Some(body))
                    .await?;
                match resp.status_code() {
                    200 => {}
                    413 => {
                        return Err(AuthCloudflareError::KvError(
                            "auth-session-store: the session's cell has no room for the nonce"
                                .into(),
                        ))
                    }
                    status => {
                        return Err(AuthCloudflareError::KvError(format!(
                            "auth-session-store consume answered {status}"
                        )))
                    }
                }
                let answer: ConsumeAnswer = resp.json().await.map_err(|e| {
                    AuthCloudflareError::KvError(format!("auth-session-store consume body: {e}"))
                })?;
                Ok(answer.fresh)
            }
        }
    }

    async fn use_request_nonce(
        &self,
        session_nonce: &str,
        identity_key: &str,
        request_nonce: &str,
        ttl_seconds: Option<u64>,
    ) -> Result<RequestUse> {
        let body = UseBody {
            nonce: request_nonce.to_string(),
            ttl_seconds,
            identity: Some(identity_key.to_string()),
        };
        let answer = self.session_consume(session_nonce, &body).await?;
        Ok(answer.map_or(RequestUse::PastBound, |answer| answer.read(identity_key)))
    }

    async fn get_session_and_consume(
        &self,
        session_nonce: &str,
        request_nonce: &str,
        ttl_seconds: Option<u64>,
    ) -> Result<Option<(Option<StoredSession>, bool)>> {
        let body = UseBody {
            nonce: request_nonce.to_string(),
            ttl_seconds,
            identity: None,
        };
        let answer = self.session_consume(session_nonce, &body).await?;
        Ok(answer.map(|answer| (answer.session, answer.fresh)))
    }

    async fn release_nonce(&self, scope: &str, nonce: &str) -> Result<()> {
        match route_scope(scope) {
            ScopeRoute::Kv => unreachable!("nonce scopes use Durable Objects"),
            ScopeRoute::Do => {
                let body = serde_json::to_string(&NonceBody {
                    nonce: nonce.to_string(),
                    ttl_seconds: None,
                })?;
                let resp = self
                    .call(scope, Method::Post, "/release", Some(body))
                    .await?;
                if resp.status_code() != 204 {
                    return Err(AuthCloudflareError::KvError(format!(
                        "auth-session-store release answered {}",
                        resp.status_code()
                    )));
                }
                Ok(())
            }
        }
    }

    async fn lane_put(&self, lane: &LaneRecord) -> Result<bool> {
        let body = serde_json::to_string(&LanePutBody { lane: lane.clone() })
            .map_err(|e| AuthCloudflareError::SerializationError(e.to_string()))?;
        let res = self
            .call(&lane.id, Method::Put, "/lane", Some(body))
            .await?;
        if res.status_code() != 204 {
            return Err(AuthCloudflareError::KvError(format!(
                "auth-session-store lane put: status {}",
                res.status_code()
            )));
        }
        Ok(true)
    }

    async fn lane_verify(&self, ask: &LaneVerifyAsk) -> Result<Option<LaneVerdict>> {
        let body = serde_json::to_string(&LaneVerifyBody {
            ask: ask.clone(),
            idle_ms: Some(LANE_IDLE_MS),
        })
        .map_err(|e| AuthCloudflareError::SerializationError(e.to_string()))?;
        let mut res = self
            .call(&ask.id, Method::Post, "/lane-verify", Some(body))
            .await?;
        if res.status_code() != 200 {
            return Err(AuthCloudflareError::KvError(format!(
                "auth-session-store lane verify: status {}",
                res.status_code()
            )));
        }
        let verdict: LaneVerdict = res.json().await.map_err(|e| {
            AuthCloudflareError::KvError(format!("auth-session-store lane verify body: {e}"))
        })?;
        Ok(Some(verdict))
    }
}

/// `now` for callers outside a Worker request (tests); the object itself reads
/// the runtime clock.
#[allow(dead_code)]
fn now_ms() -> u64 {
    current_time_ms()
}

#[cfg(test)]
impl SessionCell {
    /// Fill the cell with one long nonce so that `room` bytes are left under
    /// [`CELL_BYTES_LIMIT`].
    pub(crate) fn fill_leaving(&mut self, room: usize) {
        self.consumed.insert(String::new(), u64::MAX);
        let nonce = "A".repeat(CELL_BYTES_LIMIT - room - self.stored_bytes());
        self.consumed.remove("");
        self.consumed.insert(nonce, u64::MAX);
        assert_eq!(self.stored_bytes(), CELL_BYTES_LIMIT - room);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The stored cell is at most `CELL_BYTES_LIMIT` bytes: a nonce that would
    /// pass it is not recorded, the cell as it was; one that fits is; a used
    /// one is still refused as used.
    #[test]
    fn a_cell_is_bounded_in_bytes_and_keeps_what_it_held_at_the_bound() {
        let mut c = SessionCell::default();
        // A nonce of 44 characters is 44 + 17 bytes of the cell: its two
        // quotes, a colon, a comma and a 13-digit time.
        let now = 1_700_000_000_000;
        c.save(session("n1"), 3_600, now);
        assert_eq!(c.consume_bounded("r1", Some(60), now), NonceUse::Fresh);
        c.fill_leaving(44 + 17);
        let before = c.clone();
        let (long, fits) = ("B".repeat(45), "C".repeat(44));
        assert_eq!(c.consume_bounded(&long, Some(60), now), NonceUse::PastBound);
        assert!(!c.consume(&long, Some(60), now));
        assert_eq!(c, before);
        assert_eq!(c.consume_bounded(&fits, Some(60), now), NonceUse::Fresh);
        assert_eq!(c.stored_bytes(), CELL_BYTES_LIMIT);
        assert_eq!(c.consume_bounded(&fits, Some(60), now), NonceUse::Used);
        assert_eq!(c.consume_bounded("r1", Some(60), now), NonceUse::Used);
    }

    /// A session at the count's cap with every nonce at the longest the door
    /// takes is under the bound, and takes the next one for its oldest; one
    /// the bound refuses there lets nothing go.
    #[test]
    fn a_full_session_of_the_longest_nonces_is_under_the_byte_bound() {
        let now = 1_700_000_000_000;
        let mut c = SessionCell::default();
        let mut longest = session(&"A".repeat(88));
        longest.peer_nonce = Some("A".repeat(88));
        longest.created_at = now;
        longest.last_update = now;
        c.save(longest, 3_600, now);
        for i in 0..=CONSUMED_CAP {
            let nonce = format!("{i:088}");
            assert_eq!(c.consume_bounded(&nonce, None, now), NonceUse::Fresh);
        }
        assert_eq!(c.consumed.len(), CONSUMED_CAP);
        assert!(c.stored_bytes() < CELL_BYTES_LIMIT, "{}", c.stored_bytes());
        let before = c.clone();
        let long = "B".repeat(CELL_BYTES_LIMIT);
        assert_eq!(c.consume_bounded(&long, None, now), NonceUse::PastBound);
        assert_eq!(c, before);
    }

    fn use_body(identity: Option<&str>) -> UseBody {
        UseBody {
            nonce: "r1".into(),
            ttl_seconds: Some(3_600),
            identity: identity.map(str::to_string),
        }
    }

    fn put(session: StoredSession, kind: PutKind) -> PutBody {
        PutBody {
            session,
            ttl_seconds: 3_600,
            kind,
        }
    }

    const HOUR_MS: u64 = 3_600_000;

    /// A request used once is not used again at any moment of its session's
    /// life, at its end, or after it: the cell that holds no live session
    /// records nothing, and nothing brings an ended session back.
    #[test]
    fn a_request_used_once_is_never_used_again_whenever_its_session_ends() {
        let own = "02".repeat(33);
        let mut c = SessionCell::default();
        let opened = session("n1");
        c.save(opened.clone(), 3_600, 1);
        let used = |c: &mut SessionCell, now| c.use_request(&own, "r1", Some(3_600), now);
        assert_eq!(used(&mut c, 2), RequestUse::Fresh(opened.clone()));
        let end = c.expires_at_ms;
        assert_eq!(end, 1 + HOUR_MS);
        assert_eq!(used(&mut c, end - 1), RequestUse::Used);
        for now in [end, end + 1, end + HOUR_MS] {
            let before = c.clone();
            assert_eq!(used(&mut c, now), RequestUse::NoSession);
            for kind in [PutKind::Update, PutKind::Adopt] {
                assert!(!c.put(put(opened.clone(), kind), now));
            }
            assert_eq!(c, before);
        }
        // The cell let go: the session's own copy has ended with it.
        let mut c = SessionCell::default();
        assert!(!c.put(put(opened.clone(), PutKind::Adopt), end));
        assert!(!c.put(put(opened, PutKind::Update), end - 1));
        assert_eq!(used(&mut c, end), RequestUse::NoSession);
        assert_eq!(c, SessionCell::default());
    }

    /// Nothing is recorded for a request that is not the session's: another
    /// identity, or a handshake that never completed.
    #[test]
    fn a_session_is_used_by_its_own_identity_alone() {
        let own = "02".repeat(33);
        let mut c = SessionCell::default();
        c.save(session("n1"), 3_600, 1);
        let before = c.clone();
        let other = c.use_request(&"03".repeat(33), "r1", None, 2);
        assert_eq!(other, RequestUse::AnotherIdentity);
        assert_eq!(c, before);
        c.session.as_mut().unwrap().is_authenticated = false;
        let opened = c.use_request(&own, "r1", None, 2);
        assert_eq!(opened, RequestUse::NotAuthenticated);
        assert_eq!(c.consumed, before.consumed);
    }

    /// Past half its life a session slides with the request that uses it, its
    /// nonces with it; before that, and for a used nonce, it stays.
    #[test]
    fn a_session_slides_in_the_step_that_uses_it() {
        let own = "02".repeat(33);
        let mut c = SessionCell::default();
        c.save(session("n1"), 3_600, 1);
        let half = 1 + HOUR_MS / 2;
        c.use_request(&own, "r1", Some(3_600), half - 1);
        assert_eq!(c.expires_at_ms, 1 + HOUR_MS);
        assert_eq!(
            c.use_request(&own, "r1", Some(3_600), half),
            RequestUse::Used
        );
        assert_eq!(c.expires_at_ms, 1 + HOUR_MS);
        let RequestUse::Fresh(slid) = c.use_request(&own, "r2", Some(3_600), half) else {
            panic!("a new nonce over a live session");
        };
        assert_eq!(slid.last_update, half);
        assert_eq!(c.expires_at_ms, half + HOUR_MS);
        let last = half + HOUR_MS - 1;
        assert_eq!(
            c.use_request(&own, "r1", Some(3_600), last),
            RequestUse::Used
        );
    }

    /// A session minted in KV is taken by its object for the rest of its own
    /// life, and an update keeps a live one.
    #[test]
    fn a_kv_session_is_adopted_for_the_rest_of_its_own_life() {
        let mut cold = session("n1");
        cold.last_update = 1_000;
        let mut c = SessionCell::default();
        assert!(c.put(put(cold.clone(), PutKind::Adopt), HOUR_MS));
        assert_eq!(c.expires_at_ms, 1_000 + HOUR_MS);
        assert!(c.put(put(cold.clone(), PutKind::Adopt), HOUR_MS + 1));
        assert_eq!(c.expires_at_ms, 1_000 + HOUR_MS);
        assert!(c.put(put(cold, PutKind::Update), HOUR_MS + 1));
        assert_eq!(c.expires_at_ms, 2 * HOUR_MS + 1);
    }

    /// The object's answer as the door reads it, for each case; and the call
    /// without an identity answers as it has.
    #[test]
    fn the_doors_one_call_is_answered_whole() {
        let own = "02".repeat(33);
        let ask = |c: &mut SessionCell, identity: &str| {
            let (answer, status) = c.session_consume(&use_body(Some(identity)), 2);
            (answer.read(identity), status)
        };
        let mut c = SessionCell::default();
        assert_eq!(ask(&mut c, &own), (RequestUse::NoSession, 200));
        c.save(session("n1"), 3_600, 1);
        let other = "03".repeat(33);
        assert_eq!(ask(&mut c, &other), (RequestUse::AnotherIdentity, 200));
        let fresh = RequestUse::Fresh(session("n1"));
        assert_eq!(ask(&mut c, &own), (fresh, 200));
        assert_eq!(ask(&mut c, &own), (RequestUse::Used, 200));
        c.release("r1");
        c.fill_leaving(1);
        assert_eq!(ask(&mut c, &own).1, 413);
        assert!(!c.consumed.contains_key("r1"));

        let mut c = SessionCell::default();
        c.save(session("n1"), 3_600, 1);
        for fresh in [true, false] {
            let (answer, status) = c.session_consume(&use_body(None), 2);
            assert_eq!((answer.session.is_some(), answer.fresh), (true, fresh));
            assert_eq!(status, 200);
        }
        // The bodies of the calls that name no kind and no identity.
        let save = SaveBody {
            session: session("n1"),
            ttl_seconds: 3_600,
        };
        let read: PutBody = serde_json::from_str(&serde_json::to_string(&save).unwrap()).unwrap();
        assert_eq!(read, put(session("n1"), PutKind::New));
        let read: UseBody = serde_json::from_str(r#"{"nonce":"r1","ttl_seconds":3600}"#).unwrap();
        assert_eq!(read, use_body(None));
    }

    /// The object reads a call whole, then loads its cell, judges and stores
    /// with nothing else awaited between: of two uses of one nonce that
    /// arrive together, one is taken (run in `tests/workerd`).
    #[test]
    fn the_object_reads_its_input_before_it_loads_its_cell() {
        let src = include_str!("do_session.rs");
        let handler = &src[src
            .find("    async fn fetch(&self, mut req: Request)")
            .unwrap()..];
        let handler = &handler[..handler.find("\n    }\n").unwrap()];
        let load = handler.find("self.load().await").unwrap();
        assert!(handler.find("req.text().await").unwrap() < load);
        assert!(!handler[load..].contains("req."));
        let calls = [
            "self.load()",
            "self.store(&cell)",
            "self.arm_gc(",
            ".delete_all()",
        ];
        let awaited = handler[load..].matches(".await").count();
        let known: usize = calls.iter().map(|call| handler.matches(call).count()).sum();
        assert_eq!(awaited, known, "nothing awaited but the cell's own storage");
    }

    /// A session built by hand: `StoredSession::new` reads the JS clock, which
    /// does not exist under native `cargo test`.
    fn session(nonce: &str) -> StoredSession {
        StoredSession {
            session_nonce: nonce.to_string(),
            peer_identity_key: "02".repeat(33),
            peer_nonce: None,
            is_authenticated: true,
            certificates_required: false,
            certificates_validated: false,
            created_at: 1,
            last_update: 1,
        }
    }

    fn lane(id: &str, identity: &str, key: &str, expires_at_ms: u64) -> LaneRecord {
        LaneRecord {
            id: id.to_string(),
            key: key.to_string(),
            identity: identity.to_string(),
            expires_at_ms,
            last_h: 0,
            seen_mask: 0,
            minted_at_ms: 1_000,
        }
    }

    /// The 2026-09-14 gate LOW-4: an object holding a LANE (no session) must
    /// consume no per-request nonce — a general message naming a lane id as
    /// its `your-nonce` used to grow the lane object toward the value cap.
    #[test]
    fn a_lane_object_consumes_no_session_nonce() {
        let mut c = SessionCell::default();
        c.lane_put(lane(
            &"ab".repeat(32),
            &"02".repeat(33),
            &"cd".repeat(32),
            5_000_000,
        ));
        assert!(!c.is_expired(1_000));
        let (session, fresh) = c.get_and_consume("some-nonce", None, 1_000);
        assert!(session.is_none());
        assert!(!fresh, "nothing is burnt against a lane");
        assert!(
            c.consumed.is_empty(),
            "the lane object stays empty of nonces"
        );
        let (_, again) = c.get_and_consume("some-nonce", None, 1_000);
        assert!(!again);
    }

    fn lane_ask(l: &LaneRecord, h: u64, method: &str, path: &str, body: &str) -> LaneVerifyAsk {
        use crate::middleware::session_lane::{frame_mac, http_event};
        let key = hex32(&l.key).unwrap();
        LaneVerifyAsk {
            id: l.id.clone(),
            identity: l.identity.clone(),
            h,
            method: method.to_string(),
            path_and_query: path.to_string(),
            body_sha256: hex::encode(crate::middleware::session_lane::body_digest(
                body.as_bytes(),
            )),
            mac: hex::encode(frame_mac(&key, h, &http_event(method, path), body)),
        }
    }

    #[test]
    fn a_lane_object_holds_no_session_serves_its_lane_and_lives_by_the_lanes_window() {
        let key = "3189aaa50e7da56072898a9fb1c62af598b6d69f12c300f907b8c85b74d7dca4";
        let id = "ab".repeat(32);
        let identity = "02".repeat(33);
        let mut c = SessionCell::default();
        assert!(c.is_expired(1_000), "an empty cell is expired");
        c.lane_put(lane(&id, &identity, key, 5_000_000));
        assert!(!c.is_expired(1_000), "a lane keeps the object alive");
        assert!(c.get(1_000).is_none(), "a lane object answers no session");
        assert!(c.is_expired(5_000_000), "…until the lane's window ends");
        let l = c.lane.clone().unwrap();
        let ok = c.lane_verify(
            &lane_ask(&l, 1, "GET", "/results?identity=02", ""),
            1_000,
            LANE_IDLE_MS,
        );
        assert!(ok.ok, "{ok:?}");
        assert_eq!(ok.identity.as_deref(), Some(identity.as_str()));
        assert_eq!(ok.key.as_deref(), Some(key));
        assert_eq!(
            c.expires_at_ms,
            1_000 + LANE_IDLE_MS,
            "a good call refreshes the object's window"
        );
        let replay = c.lane_verify(
            &lane_ask(&l, 1, "GET", "/results?identity=02", ""),
            1_000,
            LANE_IDLE_MS,
        );
        assert_eq!(replay.reason.as_deref(), Some("replay"));
        assert!(replay.key.is_none(), "a refusal never leaks the key");
    }

    #[test]
    fn a_lane_verify_refuses_a_foreign_identity_a_foreign_id_a_missing_lane_and_a_malformed_digest()
    {
        let key = "3189aaa50e7da56072898a9fb1c62af598b6d69f12c300f907b8c85b74d7dca4";
        let id = "ab".repeat(32);
        let identity = "02".repeat(33);
        let mut c = SessionCell::default();
        let l = lane(&id, &identity, key, 5_000_000);
        let none = c.lane_verify(&lane_ask(&l, 1, "GET", "/x", ""), 1_000, LANE_IDLE_MS);
        assert_eq!(
            none.reason.as_deref(),
            Some("unknown-session"),
            "no lane in the object"
        );
        c.lane_put(l.clone());
        let mut foreign = lane_ask(&l, 2, "GET", "/x", "");
        foreign.identity = "03".repeat(33);
        assert_eq!(
            c.lane_verify(&foreign, 1_000, LANE_IDLE_MS)
                .reason
                .as_deref(),
            Some("unknown-session")
        );
        let mut other = lane_ask(&l, 2, "GET", "/x", "");
        other.id = "cd".repeat(32);
        assert_eq!(
            c.lane_verify(&other, 1_000, LANE_IDLE_MS).reason.as_deref(),
            Some("unknown-session")
        );
        let mut bad = lane_ask(&l, 2, "GET", "/x", "");
        bad.body_sha256 = "zz".into();
        assert_eq!(
            c.lane_verify(&bad, 1_000, LANE_IDLE_MS).reason.as_deref(),
            Some("malformed")
        );
        assert_eq!(c.lane.as_ref().unwrap().last_h, 0, "nothing accepted");
        let good = lane_ask(&l, 2, "GET", "/x", "");
        assert!(c.lane_verify(&good, 1_000, LANE_IDLE_MS).ok);
        let session_json = serde_json::to_string(&c).unwrap();
        assert!(
            session_json.contains("\"lane\""),
            "the lane persists in the cell"
        );
        let empty = serde_json::to_string(&SessionCell::default()).unwrap();
        assert!(!empty.contains("lane"), "an old cell serializes as before");
    }

    #[test]
    fn a_cell_answers_nothing_when_absent_or_expired_and_the_session_inside_its_life() {
        let mut c = SessionCell::default();
        assert!(c.get(1_000).is_none());
        c.save(session("n1"), 3_600, 1_000);
        assert_eq!(c.expires_at_ms, 1_000 + 3_600_000);
        assert_eq!(c.get(1_000).map(|s| s.session_nonce.as_str()), Some("n1"));
        assert_eq!(
            c.get(1_000 + 3_600_000 - 1)
                .map(|s| s.session_nonce.as_str()),
            Some("n1")
        );
        assert!(
            c.get(1_000 + 3_600_000).is_none(),
            "expired at exactly the deadline"
        );
        assert!(c.is_expired(1_000 + 3_600_000));
    }

    #[test]
    fn consume_is_a_put_if_absent_remembered_for_the_session_s_life() {
        // No session (the two-step `/consume` path): the KV backend's TTL
        // semantics, floored at 60 s.
        let mut c = SessionCell::default();
        assert!(c.consume("r2", None, 12));
        assert!(!c.consume("r2", None, 12 + 59_999));
        assert!(
            c.consume("r2", None, 12 + 60_000),
            "its memory lapsed: fresh again"
        );
        // A live session: the nonce is remembered for the LONGER of the TTL
        // and the session's remaining life (NEW-3).
        let mut c = SessionCell::default();
        c.save(session("n1"), 3_600, 0);
        assert!(c.consume("r1", Some(60), 10));
        assert!(!c.consume("r1", Some(60), 11), "a replay is refused");
        assert!(
            !c.consume("r1", Some(60), 10 + 60_000),
            "the TTL lapsed but the session lives: still refused"
        );
        assert!(
            !c.consume("r1", Some(60), 3_599_999),
            "remembered to the session's last millisecond"
        );
        assert!(
            c.consume("r1", Some(60), 3_600_000),
            "the session died with it"
        );
        // The caller's TTL, when LONGER than the session's life, is honoured.
        let mut c = SessionCell::default();
        c.save(session("n1"), 60, 0);
        assert!(c.consume("r3", Some(3_600), 10));
        assert!(!c.consume("r3", Some(3_600), 10 + 3_599_999));
        assert!(c.consume("r3", Some(3_600), 10 + 3_600_000));
    }

    /// NEW-3: the session slides on its lazy touch; a nonce consumed before
    /// the touch used to lapse while the session still answered (a captured
    /// signed request replayed, and with a lane ask minted a lane under the
    /// victim). The touch now extends every remembered nonce with the session.
    #[test]
    fn a_touch_extends_every_remembered_nonce_with_the_session() {
        let mut c = SessionCell::default();
        c.save(session("n1"), 3_600, 0);
        assert!(c.consume("r1", Some(3_600), 1_000));
        let mut touched = session("n1");
        touched.last_update = 3_000_000;
        c.save(touched, 3_600, 3_000_000); // the session now lives to 6_600_000
        assert!(
            !c.consume("r1", Some(3_600), 3_601_000),
            "past the nonce's own TTL, the session live: refused"
        );
        assert!(
            !c.consume("r1", Some(3_600), 6_599_999),
            "refused to the session's last millisecond"
        );
        assert_eq!(c.consumed.get("r1"), Some(&6_600_000));
        assert!(c.consume("r1", Some(3_600), 6_600_000));
    }

    /// The bound: past `CONSUMED_CAP` nonces the earliest-expiring go first;
    /// a busy session never grows its cell past the value cap into a 503.
    #[test]
    fn the_consumed_set_is_bounded_and_evicts_the_earliest_expiring() {
        let mut c = SessionCell::default();
        c.save(session("n1"), 3_600, 0);
        for i in 0..CONSUMED_CAP {
            assert!(c.consume(&format!("r{i}"), Some(7_200), i as u64));
        }
        assert_eq!(c.consumed.len(), CONSUMED_CAP);
        assert!(c.consume("late", Some(7_200), 10_000));
        assert_eq!(c.consumed.len(), CONSUMED_CAP, "one in, one out");
        assert!(
            !c.consumed.contains_key("r0"),
            "the earliest-expiring nonce was evicted"
        );
        assert!(c.consumed.contains_key("r1") && c.consumed.contains_key("late"));
        assert!(
            c.consume("r0", Some(7_200), 10_001),
            "evicted = fresh again (the stated residual)"
        );
    }

    #[test]
    fn release_forgets_a_nonce_and_an_update_keeps_the_consumed_set() {
        let mut c = SessionCell::default();
        c.save(session("n1"), 3_600, 0);
        assert!(c.consume("r1", Some(3_600), 1));
        c.release("r1");
        assert!(c.consume("r1", Some(3_600), 2), "released: fresh again");
        let mut touched = session("n1");
        touched.last_update = 5_000;
        c.save(touched, 3_600, 5_000);
        assert_eq!(c.session.as_ref().map(|s| s.last_update), Some(5_000));
        assert!(
            !c.consume("r1", Some(3_600), 6),
            "the update kept the consumed set"
        );
        assert_eq!(
            c.expires_at_ms,
            5_000 + 3_600_000,
            "the update extended the life"
        );
    }

    /// The one-round-trip hot path: a live session answers (Some, fresh) then
    /// (Some, replayed); an absent or expired cell answers (None, false) and
    /// burns NOTHING.
    #[test]
    fn get_and_consume_answers_both_questions_and_burns_nothing_on_a_dead_cell() {
        let mut c = SessionCell::default();
        assert_eq!(c.get_and_consume("r1", Some(60), 5), (None, false));
        assert!(c.consumed.is_empty(), "nothing burnt on an absent cell");
        c.save(session("n1"), 3_600, 0);
        let (s, fresh) = c.get_and_consume("r1", Some(60), 5);
        assert_eq!(s.as_ref().map(|s| s.session_nonce.as_str()), Some("n1"));
        assert!(fresh);
        let (s, fresh) = c.get_and_consume("r1", Some(60), 6);
        assert!(s.is_some());
        assert!(
            !fresh,
            "the replay is refused with the session still served"
        );
        let (s, fresh) = c.get_and_consume("r2", Some(60), 3_600_000);
        assert_eq!(
            (s, fresh),
            (None, false),
            "expired: nothing served, nothing burnt"
        );
        assert!(!c.consumed.contains_key("r2"));
        let answer = SessionConsumeAnswer {
            session: Some(session("n1")),
            fresh: true,
        };
        let back: SessionConsumeAnswer =
            serde_json::from_str(&serde_json::to_string(&answer).unwrap()).unwrap();
        assert_eq!(back, answer);
    }

    #[test]
    fn all_nonce_scopes_use_their_durable_object() {
        assert_eq!(route_scope("payment-derivation-prefix"), ScopeRoute::Do);
        assert_eq!(route_scope(&"ab".repeat(24)), ScopeRoute::Do);
        assert_eq!(route_scope("anything-else"), ScopeRoute::Do);
    }

    #[test]
    fn the_wire_bodies_round_trip_and_the_cell_persists_whole() {
        let save = SaveBody {
            session: session("n1"),
            ttl_seconds: 3_600,
        };
        let back: SaveBody = serde_json::from_str(&serde_json::to_string(&save).unwrap()).unwrap();
        assert_eq!(back, save);
        let nb: NonceBody = serde_json::from_str(r#"{"nonce":"r1"}"#).unwrap();
        assert_eq!(nb.ttl_seconds, None);
        let mut c = SessionCell::default();
        c.save(session("n1"), 3_600, 7);
        assert!(c.consume("r1", Some(10), 8));
        let back: SessionCell = serde_json::from_str(&serde_json::to_string(&c).unwrap()).unwrap();
        assert_eq!(back, c);
    }
}
