//! Worker-compatible storage client for storage.babbage.systems.
//!
//! Implements BRC-103/104 authentication using `worker::Fetch` instead of
//! `reqwest`, making it compatible with Cloudflare Workers' WASM environment.
//!
//! This is a minimal client exposing only the RPC methods needed for payment
//! processing: `make_available`, `find_or_insert_user`, and `internalize_action`.

use super::call_error::{ErrorAnswer, StorageCallError};
use super::json_rpc::{JsonRpcError, JsonRpcResponse};
use super::wire::{internalize_payload, RpcPayload};
use crate::error::{AuthCloudflareError, Result};
use bsv_middleware_core::auth::verify_message_signature;
use bsv_middleware_core::SessionBinding;
use bsv_sdk::auth::transports::{signed_response_headers, HttpResponse};
use bsv_sdk::auth::types::{AuthMessage, MessageType, AUTH_PROTOCOL_ID};
use bsv_sdk::auth::utils::create_nonce;
use bsv_sdk::primitives::hash::sha256;
use bsv_sdk::primitives::{to_base64, PublicKey};
use bsv_sdk::wallet::{
    Counterparty, CreateSignatureArgs, Protocol, SecurityLevel, VerifySignatureArgs,
};
use rand::RngCore;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use worker::kv::KvStore;

/// A failed storage call: its error, and the `data` member of the
/// server's JSON-RPC error when the server answered one.
#[derive(Debug)]
pub(crate) struct RpcFailure {
    /// The error [`WorkerStorageClient::rpc_call`] answers.
    pub(crate) error: AuthCloudflareError,
    /// The JSON-RPC error's `data`, as the server wrote it (read by the
    /// refund's calls, feature `refund`).
    #[cfg_attr(not(feature = "refund"), allow(dead_code))]
    pub(crate) data: Option<Value>,
    /// The action named by a reply that is not the server's verified answer
    /// ([`RpcReply::read_verified`]): what to abort, and nothing else.
    #[cfg_attr(not(feature = "refund"), allow(dead_code))]
    pub(crate) unverified_reference: Option<String>,
}

impl RpcFailure {
    /// The failure of a call the server answered with a JSON-RPC error.
    pub(crate) fn of_rpc_error(error: super::json_rpc::JsonRpcError) -> Self {
        let data = error.data.clone();
        Self {
            error: AuthCloudflareError::TransportError(format!("RPC error: {}", error)),
            data,
            unverified_reference: None,
        }
    }
}

impl From<AuthCloudflareError> for RpcFailure {
    fn from(error: AuthCloudflareError) -> Self {
        Self {
            error,
            data: None,
            unverified_reference: None,
        }
    }
}

/// One call's HTTP answer read as the untyped calls read it: the result,
/// or the error each failure has always been.
fn read_rpc_answer<T: DeserializeOwned>(
    id: u64,
    status: u16,
    response_text: &str,
) -> std::result::Result<T, RpcFailure> {
    if !(200..300).contains(&status) {
        return Err(AuthCloudflareError::TransportError(format!(
            "Storage server returned {}: {}",
            status, response_text
        ))
        .into());
    }

    // Parse JSON-RPC response
    let rpc_resp: JsonRpcResponse = serde_json::from_str(response_text).map_err(|e| {
        AuthCloudflareError::SerializationError(format!(
            "Failed to parse RPC response: {} - body: {}",
            e, response_text
        ))
    })?;

    // Check for JSON-RPC error
    if let Some(error) = rpc_resp.error {
        return Err(RpcFailure::of_rpc_error(error));
    }

    // Check ID match
    if rpc_resp.id != id {
        return Err(AuthCloudflareError::TransportError(format!(
            "RPC response ID mismatch: expected {}, got {}",
            id, rpc_resp.id
        ))
        .into());
    }

    // Deserialize result
    let result_value = rpc_resp.result.unwrap_or(Value::Null);
    serde_json::from_value(result_value)
        .map_err(|e| AuthCloudflareError::SerializationError(e.to_string()).into())
}

/// The error of a reply that is not the storage server's verified answer.
fn not_verified(why: &str) -> AuthCloudflareError {
    AuthCloudflareError::TransportError(format!(
        "storage reply is not the server's verified answer: {why}"
    ))
}

/// The HTTP status the wallet storage server signs a JSON-RPC answer with,
/// a success or a refusal. An answer too large for its response bound
/// comes signed as 413 (`-32005`) instead, and reads as `NoAnswer`.
const ANSWER_STATUS: u16 = 200;

/// One attempt's reply as read: what the untyped calls read (its status
/// and text), and what verifying it as the server's needs (the attempt's
/// request ID, the reply's headers, the session it was sent under).
pub(crate) struct RpcReply {
    id: u64,
    status: u16,
    text: String,
    request_id: [u8; 32],
    headers: Vec<(String, String)>,
    /// Our session nonce and the server's identity key, at the send.
    session: Option<(String, PublicKey)>,
}

impl RpcReply {
    /// The untyped calls' reading: no verification, as they always have.
    fn read<T: DeserializeOwned>(&self) -> std::result::Result<T, RpcFailure> {
        read_rpc_answer(self.id, self.status, &self.text)
    }

    /// The refund's reading: a result, or the server's own refusal with its
    /// `data`, only from the storage server's verified answer to this call.
    /// A 2xx reply that is not one is a `TransportError` that says why, with
    /// no `data`, and names the action it speaks of so that it can be
    /// aborted. A reply with another status is the untyped call's error.
    #[cfg(feature = "refund")]
    fn read_verified<T: DeserializeOwned>(
        &self,
        wallet: &bsv_sdk::wallet::ProtoWallet,
    ) -> std::result::Result<T, RpcFailure> {
        if !(200..300).contains(&self.status) {
            return self.read();
        }
        let Err(why) = self
            .verify(wallet)
            .and_then(|()| self.answer_to_this_call())
        else {
            return self.read();
        };
        let unverified_reference = serde_json::from_str::<Value>(&self.text)
            .ok()
            .and_then(|reply| Some(reply.pointer("/result/reference")?.as_str()?.to_string()));
        Err(RpcFailure {
            error: not_verified(&why),
            data: None,
            unverified_reference,
        })
    }

    /// The typed calls' reading: a result, or [`StorageCallError::Answered`],
    /// only for the storage server's verified answer to this call; every
    /// other reply is [`StorageCallError::NoAnswer`] with the error the
    /// untyped call answers for it (or, for a success reply that does not
    /// verify, a `TransportError` that says why).
    fn read_typed<T: DeserializeOwned>(
        &self,
        wallet: &bsv_sdk::wallet::ProtoWallet,
    ) -> std::result::Result<T, StorageCallError> {
        let untyped = self.read::<T>();
        let the_servers = self
            .verify(wallet)
            .and_then(|()| self.answer_to_this_call());
        match (untyped, the_servers) {
            (Ok(value), Ok(None)) => Ok(value),
            (Err(failure), Ok(Some(answer))) => {
                // The untyped call read the same JSON-RPC error: its text
                // is "RPC error: " and the answer, as `From` writes it.
                debug_assert_eq!(
                    failure.error.to_string(),
                    AuthCloudflareError::from(StorageCallError::Answered(answer.clone()))
                        .to_string()
                );
                Err(StorageCallError::Answered(answer))
            }
            (Err(failure), _) => Err(StorageCallError::NoAnswer(failure.error)),
            (Ok(_), Err(why)) => Err(StorageCallError::NoAnswer(not_verified(&why))),
            (Ok(_), Ok(Some(_))) => Err(StorageCallError::NoAnswer(not_verified(
                "an error and a result",
            ))),
        }
    }

    /// The reply's BRC-104 signature, verified as bsv-rs's own client
    /// (`AuthFetch` over `Peer`) verifies a general message's response:
    /// `your_nonce` is our session nonce, the sender is the session's
    /// server identity key, the message carries a nonce, its request ID is
    /// this attempt's, and the signature over the payload bsv-rs writes for
    /// a response ([`HttpResponse::to_payload`]: request ID, status, the
    /// headers [`signed_response_headers`] selects, body) verifies under
    /// the key ID "`nonce` `our session nonce`" for the server's key.
    fn verify(&self, wallet: &bsv_sdk::wallet::ProtoWallet) -> std::result::Result<(), String> {
        let Some((our_nonce, server_key)) = &self.session else {
            return Err("no session".into());
        };
        let header = |name: &str| {
            self.headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.as_str())
        };
        let your_nonce = header(headers::YOUR_NONCE).ok_or("not signed (no your-nonce)")?;
        if your_nonce != our_nonce {
            return Err("signed for another session".into());
        }
        let sender = header(headers::IDENTITY_KEY).ok_or("not signed (no identity key)")?;
        if !sender.eq_ignore_ascii_case(&server_key.to_hex()) {
            return Err("signed by a key that is not the server's".into());
        }
        if header(headers::MESSAGE_TYPE) == Some("certificateRequest") {
            return Err("a certificate request, not an answer".into());
        }
        let nonce = header(headers::NONCE)
            .filter(|nonce| !nonce.is_empty())
            .ok_or("not signed (no message nonce)")?;
        let signature = header(headers::SIGNATURE).ok_or("not signed (no signature)")?;
        if signature.is_empty() || signature.len() > 2048 {
            return Err("a signature out of bounds".into());
        }
        let signature = hex::decode(signature).map_err(|_| "a signature that is not hex")?;
        let request_id = header(headers::REQUEST_ID)
            .and_then(|id| bsv_sdk::primitives::from_base64(id).ok())
            .ok_or("not signed (no request ID)")?;
        if request_id != self.request_id {
            return Err("signed for another request".into());
        }
        let payload = HttpResponse {
            request_id: self.request_id,
            status: self.status,
            headers: signed_response_headers(self.headers.iter().map(|(k, v)| (k, v)))
                .map_err(|e| e.to_string())?,
            body: self.text.as_bytes().to_vec(),
        }
        .to_payload();
        let mut message = AuthMessage::new(MessageType::General, server_key.clone());
        message.nonce = Some(nonce.to_string());
        message.your_nonce = Some(your_nonce.to_string());
        message.payload = Some(payload);
        message.signature = Some(signature);
        let session = SessionBinding::new(our_nonce.clone(), server_key.to_hex(), None);
        match verify_message_signature(wallet, &message, &session) {
            Ok(true) => Ok(()),
            _ => Err("the signature does not verify".into()),
        }
    }

    /// The reply as this call's JSON-RPC 2.0 answer: `Ok(None)` for a
    /// result, `Ok(Some(answer))` for an error object, `Err` for anything
    /// else (another status, another id, another shape).
    fn answer_to_this_call(&self) -> std::result::Result<Option<Box<ErrorAnswer>>, String> {
        if self.status != ANSWER_STATUS {
            return Err(format!("HTTP status {}", self.status));
        }
        let response: Value =
            serde_json::from_str(&self.text).map_err(|_| "a body that is not JSON".to_string())?;
        if response.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return Err("not a JSON-RPC 2.0 response".into());
        }
        if response.get("id").and_then(Value::as_u64) != Some(self.id) {
            return Err("an answer to another call".into());
        }
        match (response.get("error"), response.get("result")) {
            (None, Some(_)) => Ok(None),
            (Some(error), None) if error.is_object() => {
                // Read as the untyped call reads it, so that `From` gives
                // back its error exactly.
                let read: JsonRpcError = serde_json::from_value(error.clone())
                    .map_err(|_| "an error object the untyped call does not read".to_string())?;
                let mut answer = ErrorAnswer::from_error_object(error.clone());
                answer.code = read.code.map(i64::from);
                answer.message = read.message;
                answer.name = read.name;
                Ok(Some(Box::new(answer)))
            }
            _ => Err("not a JSON-RPC response (an error object or a result)".into()),
        }
    }
}

/// BRC-104 header names.
mod headers {
    pub const VERSION: &str = "x-bsv-auth-version";
    pub const IDENTITY_KEY: &str = "x-bsv-auth-identity-key";
    pub const NONCE: &str = "x-bsv-auth-nonce";
    pub const YOUR_NONCE: &str = "x-bsv-auth-your-nonce";
    pub const SIGNATURE: &str = "x-bsv-auth-signature";
    pub const MESSAGE_TYPE: &str = "x-bsv-auth-message-type";
    pub const REQUEST_ID: &str = "x-bsv-auth-request-id";
}

/// Originator string for auth operations.
const ORIGINATOR: &str = "bsv-wallet-toolbox";

/// Session state after BRC-103/104 handshake.
struct PeerSessionState {
    /// Our session nonce (base64). Retained for session re-establishment.
    our_nonce: String,
    /// Server's session nonce (base64) — stored as peer_nonce.
    peer_nonce: String,
    /// Server's identity key.
    server_identity_key: PublicKey,
}

/// Version of the [`ClientSessionSnapshot`] wire format. Bump on any
/// incompatible change; [`WorkerStorageClient::resume_session`] rejects
/// mismatched versions (callers then fall back to a fresh handshake).
pub const CLIENT_SESSION_SNAPSHOT_VERSION: u32 = 1;

/// A persistable snapshot of an established BRC-103/104 CLIENT session,
/// mirroring the TS SDK's `PeerSession` (`sessionNonce` / `peerNonce` /
/// `peerIdentityKey`).
///
/// # What this contains — and deliberately does NOT contain
///
/// Every field is **public** wire material: both session nonces were already
/// transmitted in cleartext during the handshake (they are session
/// *identifiers*, not secrets), and the server identity key is the server's
/// public key. Message authenticity rests exclusively on the wallet's private
/// key, from which a per-message signing key is BRC-42-derived at request
/// time — the private key is never part of the session and never serialized.
///
/// Per-request state is likewise never persisted: each General message signs
/// a **fresh 256-bit random nonce** and a fresh 256-bit random request ID
/// (see `send_rpc_once`), so two isolates resuming the same snapshot
/// concurrently cannot reuse a nonce — matching the TS SDK, where one
/// long-lived `PeerSession` serves any number of concurrent requests.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientSessionSnapshot {
    /// Snapshot format version (see [`CLIENT_SESSION_SNAPSHOT_VERSION`]).
    #[serde(default)]
    pub v: u32,
    /// Our session nonce (base64) from the handshake InitialRequest.
    pub our_nonce: String,
    /// The server's session nonce (base64) from the InitialResponse. This is
    /// the key the server uses to look its session up (`x-bsv-auth-your-nonce`).
    pub peer_nonce: String,
    /// The server's identity public key (compressed hex).
    pub server_identity_key: String,
}

/// Where to persist/resume the client session (Cloudflare KV).
struct KvSessionCache {
    kv: KvStore,
    key: String,
    ttl_seconds: u64,
}

/// Worker-compatible storage client for `storage.babbage.systems`.
///
/// Uses `worker::Fetch` for HTTP and inline BRC-103/104 handshake/signing
/// (no `Peer` type or tokio dependencies).
///
/// # Example
///
/// ```rust,ignore
/// use bsv_middleware_cloudflare::client::WorkerStorageClient;
/// use bsv_sdk::wallet::ProtoWallet;
/// use bsv_sdk::primitives::PrivateKey;
///
/// let wallet = ProtoWallet::new(Some(PrivateKey::from_hex("...")?));
/// let mut client = WorkerStorageClient::mainnet(wallet);
///
/// let settings = client.make_available().await?;
/// let user = client.find_or_insert_user(&identity_key).await?;
/// ```
pub struct WorkerStorageClient {
    endpoint_url: String,
    wallet: bsv_sdk::wallet::ProtoWallet,
    next_id: u64,
    session: Option<PeerSessionState>,
    /// Optional KV persistence of the session across (stateless) isolates.
    session_cache: Option<KvSessionCache>,
    /// True while the current `session` was resumed from a snapshot rather
    /// than established by a handshake in this instance.
    session_resumed: bool,
}

impl WorkerStorageClient {
    /// Mainnet storage URL.
    pub const MAINNET_URL: &'static str = "https://storage.babbage.systems";

    /// Testnet storage URL.
    pub const TESTNET_URL: &'static str = "https://staging-storage.babbage.systems";

    /// Creates a new client for the given endpoint.
    pub fn new(wallet: bsv_sdk::wallet::ProtoWallet, endpoint_url: &str) -> Self {
        Self {
            endpoint_url: endpoint_url.trim_end_matches('/').to_string(),
            wallet,
            next_id: 1,
            session: None,
            session_cache: None,
            session_resumed: false,
        }
    }

    /// Creates a new client for mainnet.
    pub fn mainnet(wallet: bsv_sdk::wallet::ProtoWallet) -> Self {
        Self::new(wallet, Self::MAINNET_URL)
    }

    /// Creates a new client for testnet.
    pub fn testnet(wallet: bsv_sdk::wallet::ProtoWallet) -> Self {
        Self::new(wallet, Self::TESTNET_URL)
    }

    /// Returns our identity key.
    fn identity_key(&self) -> PublicKey {
        self.wallet.identity_key()
    }

    // ========================================================================
    // Session persistence (skip the 0.8–2.9 s handshake across isolates)
    // ========================================================================

    /// Persist/resume the BRC-103/104 session in Cloudflare KV under `key`.
    ///
    /// With this set, `ensure_session()` first tries to resume the snapshot
    /// stored at `key`; only on miss/parse-failure does it perform the full
    /// handshake (and then writes the fresh snapshot back, best-effort). If
    /// the server's auth layer rejects a resumed session (expired server-side,
    /// server KV wiped, server key rotated), `rpc_call` re-handshakes,
    /// overwrites the snapshot, and retries the RPC exactly once — see
    /// `is_auth_layer_rejection` for why that retry cannot double-execute.
    ///
    /// `ttl_seconds` must be comfortably below the server's session TTL
    /// (`AuthMiddlewareOptions::session_ttl_seconds`, default 3600) so a
    /// resumed session is always inside the server's window; KV clamps to a
    /// 60 s minimum. Only public handshake material is stored — never a
    /// private key (see [`ClientSessionSnapshot`]).
    pub fn use_kv_session_cache(&mut self, kv: KvStore, key: String, ttl_seconds: u64) {
        self.session_cache = Some(KvSessionCache {
            kv,
            key,
            ttl_seconds,
        });
    }

    /// True while the current session was resumed from a snapshot (KV cache
    /// or `resume_session`) rather than handshaken by this instance. Useful
    /// for logging warm vs cold auth paths.
    pub fn session_was_resumed(&self) -> bool {
        self.session_resumed
    }

    /// Exports the current session as a persistable snapshot (None if no
    /// session has been established/resumed yet).
    pub fn export_session(&self) -> Option<ClientSessionSnapshot> {
        self.session.as_ref().map(|s| ClientSessionSnapshot {
            v: CLIENT_SESSION_SNAPSHOT_VERSION,
            our_nonce: s.our_nonce.clone(),
            peer_nonce: s.peer_nonce.clone(),
            server_identity_key: s.server_identity_key.to_hex(),
        })
    }

    /// Resumes a previously exported session, skipping the handshake.
    ///
    /// Validation only checks the snapshot is well-formed (version, non-empty
    /// nonces, parseable server key) — whether the server still honors the
    /// session is discovered on the first RPC, where a rejection triggers the
    /// fresh-handshake retry in `rpc_call`.
    pub fn resume_session(&mut self, snapshot: ClientSessionSnapshot) -> Result<()> {
        if snapshot.v != CLIENT_SESSION_SNAPSHOT_VERSION {
            return Err(AuthCloudflareError::SerializationError(format!(
                "session snapshot version {} != {}",
                snapshot.v, CLIENT_SESSION_SNAPSHOT_VERSION
            )));
        }
        if snapshot.our_nonce.is_empty() || snapshot.peer_nonce.is_empty() {
            return Err(AuthCloudflareError::SerializationError(
                "session snapshot has empty nonce".into(),
            ));
        }
        let server_identity_key =
            PublicKey::from_hex(&snapshot.server_identity_key).map_err(|e| {
                AuthCloudflareError::SerializationError(format!(
                    "session snapshot server key: {}",
                    e
                ))
            })?;
        self.session = Some(PeerSessionState {
            our_nonce: snapshot.our_nonce,
            peer_nonce: snapshot.peer_nonce,
            server_identity_key,
        });
        self.session_resumed = true;
        Ok(())
    }

    /// Best-effort resume from the configured KV cache. Any failure (no
    /// cache configured, KV miss, KV error, parse/validation failure) simply
    /// returns false and the caller falls back to a fresh handshake.
    async fn try_resume_from_kv(&mut self) -> bool {
        let (key, kv) = match &self.session_cache {
            Some(c) => (c.key.clone(), &c.kv),
            None => return false,
        };
        let text = match kv.get(&key).text().await {
            Ok(Some(t)) => t,
            _ => return false,
        };
        match serde_json::from_str::<ClientSessionSnapshot>(&text) {
            Ok(snapshot) => self.resume_session(snapshot).is_ok(),
            Err(_) => false,
        }
    }

    /// Best-effort persist of the current session to the configured KV cache.
    /// Failures are logged and ignored — the session works either way; the
    /// only cost of a failed write is a handshake on some future isolate.
    async fn persist_session_to_kv(&self) {
        let cache = match &self.session_cache {
            Some(c) => c,
            None => return,
        };
        let snapshot = match self.export_session() {
            Some(s) => s,
            None => return,
        };
        let json = match serde_json::to_string(&snapshot) {
            Ok(j) => j,
            Err(_) => return,
        };
        match cache.kv.put(&cache.key, json) {
            Ok(put) => {
                // Cloudflare KV enforces a 60 s minimum TTL — clamp up.
                if let Err(e) = put
                    .expiration_ttl(cache.ttl_seconds.max(60))
                    .execute()
                    .await
                {
                    worker::console_warn!("client session KV persist skipped (non-fatal): {e:?}");
                }
            }
            Err(e) => {
                worker::console_warn!("client session KV persist skipped (non-fatal): {e:?}");
            }
        }
    }

    /// True when an HTTP response was produced by the SERVER'S AUTH LAYER
    /// rejecting the request BEFORE the JSON-RPC handler ran — i.e. the RPC
    /// definitively did NOT execute, so re-handshaking and resending is safe
    /// even for non-idempotent methods.
    ///
    /// Grounding (bsv-middleware-cloudflare `process_auth`, which wallet-infra
    /// wires in front of its JSON-RPC dispatch):
    ///   * expired/unknown session → 401 `ERR_SESSION_NOT_FOUND`
    ///   * replayed request nonce  → 401 `ERR_REPLAYED_REQUEST`
    ///   * missing auth material   → 401 `UNAUTHORIZED` / `ERR_INVALID_AUTH`
    ///   * signature mismatch (e.g. resumed session vs a rotated server key)
    ///     → `Err(InvalidAuthentication)` which the worker surfaces as a 500
    ///     whose body carries the Display string "Invalid authentication".
    ///
    /// All of these occur strictly before dispatch. Handler-side failures
    /// return signed JSON-RPC error bodies with status 200, or 5xx bodies
    /// that do not carry the auth-layer strings — those are NOT retried.
    fn is_auth_layer_rejection(status: u16, body: &str) -> bool {
        if status == 401 || status == 403 {
            return true;
        }
        status == 500
            && (body.contains("Invalid authentication")
                || body.contains("Session not found")
                || body.contains("Mutual-authentication failed"))
    }

    /// Makes a POST request using worker::Fetch.
    ///
    /// Returns the worker::Response.
    async fn fetch_post(
        url: &str,
        headers: &[(String, String)],
        body: &str,
    ) -> Result<worker::Response> {
        let worker_headers = worker::Headers::new();
        for (key, value) in headers {
            worker_headers
                .set(key, value)
                .map_err(|e| AuthCloudflareError::TransportError(format!("Header error: {}", e)))?;
        }

        let mut init = worker::RequestInit::new();
        init.with_method(worker::Method::Post)
            .with_headers(worker_headers)
            .with_body(Some(wasm_bindgen::JsValue::from_str(body)));

        let request = worker::Request::new_with_init(url, &init)
            .map_err(|e| AuthCloudflareError::TransportError(format!("Request error: {}", e)))?;

        worker::Fetch::Request(request)
            .send()
            .await
            .map_err(|e| AuthCloudflareError::TransportError(format!("Fetch error: {}", e)))
    }

    /// Performs the BRC-103/104 handshake with the storage server.
    ///
    /// 1. Creates a session nonce via `create_nonce()`
    /// 2. POSTs InitialRequest to `/.well-known/auth`
    /// 3. Parses InitialResponse and verifies signature
    /// 4. Stores session state for subsequent General messages
    async fn perform_handshake(&mut self) -> Result<()> {
        let my_identity = self.identity_key();

        // Create session nonce (counterparty=None=Self, matching Go/TS).
        // create_nonce uses WalletInterface trait (async), which ProtoWallet implements.
        let session_nonce = create_nonce(&self.wallet, None, Some(ORIGINATOR))
            .await
            .map_err(|e| AuthCloudflareError::SdkError(e.to_string()))?;

        // Build InitialRequest
        let mut msg = AuthMessage::new(MessageType::InitialRequest, my_identity);
        msg.initial_nonce = Some(session_nonce.clone());

        // Serialize and POST to /.well-known/auth
        let auth_url = format!("{}/.well-known/auth", self.endpoint_url);
        let body = serde_json::to_string(&msg)
            .map_err(|e| AuthCloudflareError::SerializationError(e.to_string()))?;

        let mut response = Self::fetch_post(
            &auth_url,
            &[("Content-Type".to_string(), "application/json".to_string())],
            &body,
        )
        .await?;

        let status = response.status_code();
        if !(200..300).contains(&status) {
            let body_text = response.text().await.unwrap_or_default();
            return Err(AuthCloudflareError::TransportError(format!(
                "Auth endpoint returned {}: {}",
                status, body_text
            )));
        }

        // Parse InitialResponse
        let response_text = response
            .text()
            .await
            .map_err(|e| AuthCloudflareError::TransportError(format!("Read error: {}", e)))?;

        let response_msg: AuthMessage = serde_json::from_str(&response_text).map_err(|e| {
            AuthCloudflareError::TransportError(format!(
                "Failed to parse auth response: {} - body: {}",
                e, response_text
            ))
        })?;

        // Verify response type
        if response_msg.message_type != MessageType::InitialResponse {
            return Err(AuthCloudflareError::InvalidAuthentication(format!(
                "Expected InitialResponse, got {:?}",
                response_msg.message_type
            )));
        }

        // Verify your_nonce matches our session nonce
        let echoed_nonce = response_msg.your_nonce.as_deref().unwrap_or("");
        if echoed_nonce != session_nonce {
            return Err(AuthCloudflareError::InvalidAuthentication(
                "InitialResponse your_nonce doesn't match our session nonce".into(),
            ));
        }

        // Get server's session nonce (initial_nonce in the response, or nonce)
        let server_nonce = response_msg
            .initial_nonce
            .as_ref()
            .or(response_msg.nonce.as_ref())
            .ok_or_else(|| {
                AuthCloudflareError::InvalidAuthentication(
                    "InitialResponse missing server nonce".into(),
                )
            })?
            .clone();

        // Verify InitialResponse signature.
        //
        // Use the SDK's signing_data() which concatenates decoded your_nonce || initial_nonce
        // (64 bytes). This matches the current TS/Go SDK behavior and storage server signing.
        let data = response_msg.signing_data();
        let key_id = response_msg.get_key_id(None); // InitialResponse ignores this param

        let signature = response_msg.signature.as_ref().ok_or_else(|| {
            AuthCloudflareError::InvalidAuthentication("InitialResponse not signed".into())
        })?;

        let protocol = Protocol::new(SecurityLevel::Counterparty, AUTH_PROTOCOL_ID);

        // Use ProtoWallet's sync verify_signature method
        let verify_result = self
            .wallet
            .verify_signature(VerifySignatureArgs {
                data: Some(data),
                hash_to_directly_verify: None,
                signature: signature.clone(),
                protocol_id: protocol,
                key_id,
                counterparty: Some(Counterparty::Other(response_msg.identity_key.clone())),
                for_self: None,
                privileged: None,
                privileged_reason: None,
                seek_permission: None,
            })
            .map_err(|e| AuthCloudflareError::SdkError(e.to_string()))?;

        if !verify_result.valid {
            return Err(AuthCloudflareError::InvalidAuthentication(
                "InitialResponse signature invalid".into(),
            ));
        }

        // Store session (freshly handshaken, not resumed from a snapshot)
        self.session = Some(PeerSessionState {
            our_nonce: session_nonce,
            peer_nonce: server_nonce,
            server_identity_key: response_msg.identity_key,
        });
        self.session_resumed = false;

        Ok(())
    }

    /// Ensures we have an authenticated session: in-memory first, then a
    /// KV-cached snapshot (if configured), then the full handshake. A fresh
    /// handshake persists its snapshot back to KV (best-effort) so subsequent
    /// isolates skip the handshake entirely.
    async fn ensure_session(&mut self) -> Result<()> {
        if self.session.is_some() {
            return Ok(());
        }
        if self.try_resume_from_kv().await {
            return Ok(());
        }
        self.perform_handshake().await?;
        self.session_resumed = false;
        self.persist_session_to_kv().await;
        Ok(())
    }

    /// Makes an authenticated JSON-RPC call to the storage server.
    ///
    /// 1. Ensures we have a BRC-103/104 session (resumed from KV when cached)
    /// 2. Writes the request once (`RpcPayload`) and sends one freshly
    ///    signed attempt (`send_rpc_once`)
    /// 3. If the server's AUTH LAYER rejected it (stale/expired session —
    ///    the RPC handler never ran, see `is_auth_layer_rejection`),
    ///    re-handshakes, overwrites the KV snapshot, and retries exactly once
    /// 4. Parses response and extracts result
    pub async fn rpc_call<T: DeserializeOwned>(
        &mut self,
        method: &str,
        params: Vec<Value>,
    ) -> Result<T> {
        self.ensure_session().await?;
        let payload = RpcPayload::write(self.take_id(), method, &params)?;
        drop(params);
        self.rpc_call_payload(payload).await
    }

    /// [`rpc_call`](Self::rpc_call), its reply read by
    /// [`RpcReply::read_verified`]: the calls a refund is built, handed over
    /// and aborted by.
    #[cfg(feature = "refund")]
    pub(crate) async fn rpc_call_verified<T: DeserializeOwned>(
        &mut self,
        method: &str,
        params: Vec<Value>,
    ) -> std::result::Result<T, RpcFailure> {
        self.ensure_session().await?;
        let payload = RpcPayload::write(self.take_id(), method, &params)?;
        drop(params);
        let reply = self.exchange(payload).await?;
        reply.read_verified(&self.wallet)
    }

    /// The request id of the next attempt.
    fn take_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    /// [`rpc_call`](Self::rpc_call) for a request already written (with the
    /// session ensured): one attempt, and one more under a fresh handshake
    /// and the next request id if the server's auth layer refused the first.
    async fn rpc_call_payload<T: DeserializeOwned>(&mut self, payload: RpcPayload) -> Result<T> {
        self.exchange(payload)
            .await?
            .read()
            .map_err(|failure| failure.error)
    }

    /// The typed calls: [`rpc_call_payload`](Self::rpc_call_payload) read
    /// by [`RpcReply::read_typed`].
    async fn rpc_call_payload_typed<T: DeserializeOwned>(
        &mut self,
        payload: RpcPayload,
    ) -> std::result::Result<T, StorageCallError> {
        let reply = self
            .exchange(payload)
            .await
            .map_err(StorageCallError::NoAnswer)?;
        reply.read_typed(&self.wallet)
    }

    /// Sends a request already written (with the session ensured): one
    /// attempt, and one more under a fresh handshake and the next request
    /// id if the server's auth layer refused the first. The reply of the
    /// last attempt, unread.
    async fn exchange(&mut self, mut payload: RpcPayload) -> Result<RpcReply> {
        let mut reply = self.send_rpc_once(&mut payload).await?;

        if Self::is_auth_layer_rejection(reply.status, &reply.text) {
            // Correctness over speed: a stale resumed session (or a session
            // that expired server-side mid-isolate) must never surface as a
            // failed RPC. The rejection came from the auth middleware BEFORE
            // dispatch, so the RPC did not execute — re-handshake, refresh
            // the cache, and resend once (fresh id/nonce/request-id/signature).
            self.session = None;
            self.session_resumed = false;
            self.perform_handshake().await?;
            self.persist_session_to_kv().await;
            let id = self.take_id();
            payload.set_id(id);
            reply = self.send_rpc_once(&mut payload).await?;
        }
        Ok(reply)
    }

    /// Signs one attempt of `payload` over the current session: a fresh
    /// 256-bit random request ID (written into the payload) and message
    /// nonce, and the signature over the payload's SHA-256 (what
    /// `create_signature` computes from the payload as `data`). Returns the
    /// BRC-104 headers of the attempt.
    pub(crate) fn sign_attempt(&self, payload: &mut RpcPayload) -> Result<Vec<(String, String)>> {
        // Generate 32-byte random request ID
        let mut request_id = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut request_id);
        payload.set_request_id(&request_id);

        // Build General AuthMessage
        let my_identity = self.identity_key();
        let mut msg = AuthMessage::new(MessageType::General, my_identity);

        // Random message nonce (matches TS: Utils.toBase64(Random(32)))
        let mut random_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut random_bytes);
        msg.nonce = Some(to_base64(&random_bytes));

        // Reference the session fields we need before signing
        let session = self.session.as_ref().ok_or_else(|| {
            AuthCloudflareError::InvalidAuthentication("no session established".into())
        })?;
        msg.your_nonce = Some(session.peer_nonce.clone());

        // A General message signs its payload: the signature is over the
        // payload's SHA-256, computed here over the one buffer.
        let key_id = msg.get_key_id(Some(&session.peer_nonce));
        let protocol = Protocol::new(SecurityLevel::Counterparty, AUTH_PROTOCOL_ID);
        let counterparty = Counterparty::Other(session.server_identity_key.clone());

        let sig_result = self
            .wallet
            .create_signature(CreateSignatureArgs {
                data: None,
                hash_to_directly_sign: Some(sha256(payload.signed())),
                protocol_id: protocol,
                key_id,
                counterparty: Some(counterparty),
                privileged: None,
                privileged_reason: None,
                seek_permission: None,
            })
            .map_err(|e| AuthCloudflareError::SdkError(e.to_string()))?;

        msg.signature = Some(sig_result.signature);

        // Build headers for the HTTP request
        let mut http_headers = vec![
            (headers::VERSION.to_string(), msg.version.clone()),
            (headers::IDENTITY_KEY.to_string(), msg.identity_key.to_hex()),
            (headers::MESSAGE_TYPE.to_string(), "general".to_string()),
            (headers::REQUEST_ID.to_string(), to_base64(&request_id)),
            ("content-type".to_string(), "application/json".to_string()),
        ];

        if let Some(ref nonce) = msg.nonce {
            http_headers.push((headers::NONCE.to_string(), nonce.clone()));
        }
        if let Some(ref your_nonce) = msg.your_nonce {
            http_headers.push((headers::YOUR_NONCE.to_string(), your_nonce.clone()));
        }
        if let Some(ref sig) = msg.signature {
            http_headers.push((headers::SIGNATURE.to_string(), hex::encode(sig)));
        }
        Ok(http_headers)
    }

    /// Sends ONE signed attempt of `payload` over the current session and
    /// returns its reply (status, body text, headers), unread. Every attempt is independently
    /// safe: a fresh JSON-RPC id (set by the caller on a retry), a fresh
    /// 256-bit random request ID, a fresh 256-bit random message nonce, and
    /// a fresh BRC-42-derived signature — nothing per-request is ever
    /// reused, whether the session was resumed or freshly handshaken. The
    /// body sent is the payload's tail, as written.
    async fn send_rpc_once(&mut self, payload: &mut RpcPayload) -> Result<RpcReply> {
        let http_headers = self.sign_attempt(payload)?;
        let request_id = payload.request_id();

        // Send the request
        let url = format!("{}/", self.endpoint_url);
        let mut response = Self::fetch_post(&url, &http_headers, payload.body()?).await?;

        // NOTE: Do NOT update peer_nonce from the response's x-bsv-auth-nonce header.
        // In the TS SDK, peerSession.peerNonce is set once during handshake and never
        // updated for General messages. The server's response nonce is a random value
        // (not HMAC-derived), and if we store it as peer_nonce:
        //   1. Session lookup fails (server indexes by handshake nonce, not random nonce)
        //   2. verifyNonce fails (random nonce is not wallet-derived)
        //   3. Signature keyID doesn't match (uses peer_nonce, server expects session nonce)

        let status = response.status_code();
        let headers = response.headers().entries().collect();
        let response_text = response.text().await.map_err(|e| {
            AuthCloudflareError::TransportError(format!("Failed to read RPC response: {}", e))
        })?;

        Ok(RpcReply {
            id: payload.id,
            status,
            text: response_text,
            request_id,
            headers,
            session: self
                .session
                .as_ref()
                .map(|s| (s.our_nonce.clone(), s.server_identity_key.clone())),
        })
    }

    // ========================================================================
    // High-level storage operations
    // ========================================================================

    /// [`rpc_call`](Self::rpc_call), its reply verified and its failure
    /// typed: the storage server's verified JSON-RPC error answer to this
    /// call ([`StorageCallError::Answered`], its `code`, `message` and
    /// `data` as sent) told from everything else
    /// ([`StorageCallError::NoAnswer`], the call may have been carried out).
    /// A success is likewise only a verified answer to this call. The rule
    /// is [`StorageCallError`]'s.
    pub async fn rpc_call_typed<T: DeserializeOwned>(
        &mut self,
        method: &str,
        params: Vec<Value>,
    ) -> std::result::Result<T, StorageCallError> {
        self.ensure_session()
            .await
            .map_err(StorageCallError::NoAnswer)?;
        let payload = RpcPayload::write(self.take_id(), method, &params)
            .map_err(StorageCallError::NoAnswer)?;
        drop(params);
        self.rpc_call_payload_typed(payload).await
    }

    /// Calls `makeAvailable` on the storage server.
    ///
    /// Returns the storage settings (chain, storage identity key, etc.).
    pub async fn make_available(&mut self) -> Result<Value> {
        self.rpc_call("makeAvailable", vec![]).await
    }

    /// Calls `findOrInsertUser` to get or create a user by identity key.
    ///
    /// Returns the user object with `userId`, `identityKey`, etc.
    pub async fn find_or_insert_user(&mut self, identity_key: &str) -> Result<Value> {
        self.rpc_call("findOrInsertUser", vec![serde_json::json!(identity_key)])
            .await
    }

    /// Calls `internalizeAction` to accept an incoming transaction.
    ///
    /// This is the key method for payment processing — it tells the storage
    /// server to record the transaction and credit the outputs to the wallet.
    ///
    /// [`internalize_action_with_tx`](Self::internalize_action_with_tx) writes the same request once, taking `tx` as bytes beside `args`.
    pub async fn internalize_action(&mut self, auth: Value, args: Value) -> Result<Value> {
        self.rpc_call("internalizeAction", vec![auth, args]).await
    }

    /// Calls `internalizeAction` with `args` and the transaction `tx` beside
    /// them, written once: the request is serialized straight into the buffer
    /// that is signed and sent, `tx` as the array of its byte values (the
    /// form the wallet storage server reads), and `tx` is released before the
    /// request is sent.
    ///
    /// The request is byte for byte the one [`internalize_action`]
    /// sends with `args` carrying `"tx": tx` (its byte values): with
    /// serde_json's sorted maps `tx` takes its sorted place among the keys;
    /// with `preserve_order` it is the first key, as `json!({"tx": .., ..})`
    /// writes it. `args` must be an object without a `tx` key.
    ///
    /// [`internalize_action`]: Self::internalize_action
    pub async fn internalize_action_with_tx(
        &mut self,
        auth: Value,
        args: Value,
        tx: Vec<u8>,
    ) -> Result<Value> {
        self.ensure_session().await?;
        let payload = self.prepare_internalize(auth, args, tx)?;
        self.rpc_call_payload(payload).await
    }

    /// The `internalizeAction` request of [`internalize_action_with_tx`],
    /// written under the next request id; `auth`, `args` and `tx` are
    /// released once it is written.
    ///
    /// [`internalize_action_with_tx`]: Self::internalize_action_with_tx
    pub(crate) fn prepare_internalize(
        &mut self,
        auth: Value,
        args: Value,
        tx: Vec<u8>,
    ) -> Result<RpcPayload> {
        let payload = internalize_payload(self.take_id(), &auth, &args, &tx)?;
        drop((auth, args, tx));
        Ok(payload)
    }

    /// Calls `listOutputs` to get wallet outputs.
    ///
    /// Returns an array of output objects with `satoshis`, `outputIndex`, etc.
    pub async fn list_outputs(&mut self, auth: Value, args: Value) -> Result<Value> {
        self.rpc_call("listOutputs", vec![auth, args]).await
    }

    /// Calls `createAction` to create an outgoing transaction.
    ///
    /// Returns a `StorageCreateActionResult` with the unsigned transaction
    /// template, input details (for signing), output details, and a reference.
    /// The caller must sign the inputs locally and then call `process_action`.
    pub async fn create_action(&mut self, auth: Value, args: Value) -> Result<Value> {
        self.rpc_call("createAction", vec![auth, args]).await
    }

    /// Calls `processAction` to process a signed transaction.
    ///
    /// After signing the template from `create_action`, call this with the
    /// signed transaction bytes and reference to broadcast and get final BEEF.
    pub async fn process_action(&mut self, auth: Value, args: Value) -> Result<Value> {
        self.rpc_call("processAction", vec![auth, args]).await
    }

    /// Calls `relinquishOutput` to remove an output from basket tracking.
    ///
    /// After sending funds to an external party (e.g. refunds), call this
    /// so the wallet stops treating the sent output as its own spendable UTXO.
    ///
    /// `args` should contain `{"basket": "<name>", "output": "<txid>.<vout>"}`.
    pub async fn relinquish_output(&mut self, auth: Value, args: Value) -> Result<Value> {
        self.rpc_call("relinquishOutput", vec![auth, args]).await
    }

    // ------------------------------------------------------------------------
    // The same calls, the failure typed (`StorageCallError`)
    // ------------------------------------------------------------------------

    /// [`make_available`](Self::make_available), its failure typed.
    pub async fn make_available_typed(&mut self) -> std::result::Result<Value, StorageCallError> {
        self.rpc_call_typed("makeAvailable", vec![]).await
    }

    /// [`find_or_insert_user`](Self::find_or_insert_user), its failure typed.
    pub async fn find_or_insert_user_typed(
        &mut self,
        identity_key: &str,
    ) -> std::result::Result<Value, StorageCallError> {
        self.rpc_call_typed("findOrInsertUser", vec![serde_json::json!(identity_key)])
            .await
    }

    /// [`internalize_action`](Self::internalize_action), its failure typed:
    /// the server's verified answer (`Answered`, its `data.code`) told from
    /// no answer (`NoAnswer`: it may have been taken). A host ends a
    /// payment's record only on a credit; a refusal's code chooses what it
    /// tells its buyer, never the record's end. At the wallet storage server,
    /// `ERR_SPEND_REFUSED` (the server's relay rules refuse the transaction it
    /// names, as presented: where that is the payment or one it rests on, a
    /// new payment may be asked for, the refused one's record kept; where it
    /// is another transaction of the bundle, the same payment is presented
    /// again without it, never a new one), `ERR_NOT_FINAL` and
    /// `ERR_IMMATURE_COINBASE` (the same payment again, never a new one) and
    /// `ERR_NOT_JUDGED` (no verdict, `data.cause` says why: never replaced by
    /// a new payment on this answer alone, the same payment again once its
    /// cause can change) come before anything is stored. So does a refused
    /// argument (`-32602`, no `data.code`): the same payment again once it is
    /// whole, or with the argument corrected, never a new one.
    /// `ERR_TX_REFUSED` and an internal error (`-32603`) can come after the
    /// payment was stored, and it may still be credited: a host handles them
    /// as `NoAnswer`, the same payment again, never a second one. A code not
    /// named here is handled as `NoAnswer` until its meaning at the server is
    /// read.
    pub async fn internalize_action_typed(
        &mut self,
        auth: Value,
        args: Value,
    ) -> std::result::Result<Value, StorageCallError> {
        self.rpc_call_typed("internalizeAction", vec![auth, args])
            .await
    }

    /// [`internalize_action_with_tx`](Self::internalize_action_with_tx), the
    /// same request written once, its failure typed.
    pub async fn internalize_action_with_tx_typed(
        &mut self,
        auth: Value,
        args: Value,
        tx: Vec<u8>,
    ) -> std::result::Result<Value, StorageCallError> {
        self.ensure_session()
            .await
            .map_err(StorageCallError::NoAnswer)?;
        let payload = self
            .prepare_internalize(auth, args, tx)
            .map_err(StorageCallError::NoAnswer)?;
        self.rpc_call_payload_typed(payload).await
    }

    /// [`list_outputs`](Self::list_outputs), its failure typed.
    pub async fn list_outputs_typed(
        &mut self,
        auth: Value,
        args: Value,
    ) -> std::result::Result<Value, StorageCallError> {
        self.rpc_call_typed("listOutputs", vec![auth, args]).await
    }

    /// [`create_action`](Self::create_action), its failure typed.
    pub async fn create_action_typed(
        &mut self,
        auth: Value,
        args: Value,
    ) -> std::result::Result<Value, StorageCallError> {
        self.rpc_call_typed("createAction", vec![auth, args]).await
    }

    /// [`process_action`](Self::process_action), its failure typed.
    pub async fn process_action_typed(
        &mut self,
        auth: Value,
        args: Value,
    ) -> std::result::Result<Value, StorageCallError> {
        self.rpc_call_typed("processAction", vec![auth, args]).await
    }

    /// [`relinquish_output`](Self::relinquish_output), its failure typed.
    pub async fn relinquish_output_typed(
        &mut self,
        auth: Value,
        args: Value,
    ) -> std::result::Result<Value, StorageCallError> {
        self.rpc_call_typed("relinquishOutput", vec![auth, args])
            .await
    }
}

#[cfg(test)]
mod tests {
    /// The `data` of the server's JSON-RPC error is kept beside the error,
    /// as `bsv-wallet-infra-cloudflare` writes a refusal.
    #[test]
    fn a_json_rpc_errors_data_is_kept() {
        let wire = serde_json::json!({
            "jsonrpc": "2.0",
            "error": {
                "code": -32602,
                "message": "createAction: explicit input x.0 is unavailable (held)",
                "data": {"code": "ERR_INPUT_UNAVAILABLE", "outpoint": "x.0", "reason": "heldByAction"},
            },
            "id": 4,
        });
        let response: JsonRpcResponse = serde_json::from_value(wire).unwrap();
        let failure = RpcFailure::of_rpc_error(response.error.unwrap());
        assert_eq!(
            failure.data,
            Some(
                serde_json::json!({"code": "ERR_INPUT_UNAVAILABLE", "outpoint": "x.0",
                                    "reason": "heldByAction"})
            )
        );
        assert!(matches!(
            &failure.error,
            AuthCloudflareError::TransportError(t)
                if t == "RPC error: JSON-RPC error -32602: createAction: explicit input x.0 is unavailable (held)"
        ));
        let plain = RpcFailure::from(AuthCloudflareError::TransportError("x".into()));
        assert!(plain.data.is_none());
    }

    /// A storage server built on this crate, signing its replies with
    /// `sign_json_response`'s own signer, and a client's session with it.
    struct Stub {
        client: bsv_sdk::wallet::ProtoWallet,
        session: crate::middleware::auth::AuthSession,
        our_nonce: String,
        server_key: PublicKey,
    }

    /// How a stub reply is signed.
    enum Signed {
        /// By the server's signer, as sent.
        AsSent,
        /// No BRC-104 header at all.
        Not,
        /// By the server's signer under another key.
        ByAnotherKey,
        /// By the server's signer, then one byte of the body changed.
        BodyChangedAfter,
    }

    impl Stub {
        fn new() -> Self {
            use bsv_sdk::primitives::PrivateKey;
            let server = PrivateKey::random();
            let client = PrivateKey::random();
            let mut nonce = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut nonce);
            let our_nonce = to_base64(&nonce);
            rand::thread_rng().fill_bytes(&mut nonce);
            let mut request_id = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut request_id);
            Stub {
                client: bsv_sdk::wallet::ProtoWallet::new(Some(client.clone())),
                session: crate::middleware::auth::AuthSession {
                    server_private_key: server.to_hex(),
                    session_nonce: to_base64(&nonce),
                    peer_nonce: Some(our_nonce.clone()),
                    peer_identity_key: client.public_key().to_hex(),
                    request_id,
                },
                our_nonce,
                server_key: server.public_key(),
            }
        }

        /// The reply to call `1` the stub sends with `status` and `body`.
        fn reply(&self, status: u16, body: &Value, signed: Signed) -> RpcReply {
            let mut session = self.session.clone();
            if let Signed::ByAnotherKey = signed {
                session.server_private_key = bsv_sdk::primitives::PrivateKey::random().to_hex();
            }
            let (mut bytes, mut headers) =
                crate::middleware::auth::signed_json_parts(body, status, &[], &session).unwrap();
            match signed {
                Signed::Not => headers.retain(|(k, _)| !k.starts_with("x-bsv-auth")),
                Signed::BodyChangedAfter => {
                    let at = bytes.iter().rposition(|b| b.is_ascii_lowercase()).unwrap();
                    bytes[at] = if bytes[at] == b'a' { b'b' } else { b'a' };
                }
                Signed::AsSent | Signed::ByAnotherKey => {}
            }
            RpcReply {
                id: 1,
                status,
                text: String::from_utf8(bytes).unwrap(),
                request_id: self.session.request_id,
                headers,
                session: Some((self.our_nonce.clone(), self.server_key.clone())),
            }
        }

        fn typed(&self, reply: &RpcReply) -> std::result::Result<Value, StorageCallError> {
            reply.read_typed::<Value>(&self.client)
        }
    }

    /// The wallet storage server's refusal of a payment, as it writes it.
    fn refusal(id: Value) -> Value {
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32602,
                "message": "Transaction 8d3d rejected by network (invalid tx)",
                "data": {"code": "ERR_TX_REFUSED", "refusal": "aborted", "txid": "8d3d"},
                "isError": true,
                "name": "WERR_INVALID_PARAMETER",
                "parameter": "tx",
            },
        })
    }

    /// The replies that are not the storage server's verified answer to
    /// this call: each `NoAnswer`, carrying the untyped call's error.
    fn not_the_servers_answer(stub: &Stub) -> Vec<(&'static str, RpcReply)> {
        let error = serde_json::json!({"code": -32000, "message": "upstream timed out",
                                       "data": {"code": "ERR_TX_REFUSED"}});
        vec![
            (
                "a 502 whose body is an error object",
                stub.reply(502, &serde_json::json!({ "error": error }), Signed::AsSent),
            ),
            (
                "a 200 answering another call's id",
                stub.reply(200, &refusal(9.into()), Signed::AsSent),
            ),
            (
                "a 200 with a null id",
                stub.reply(200, &refusal(Value::Null), Signed::AsSent),
            ),
            (
                "a 200 that is not a JSON-RPC 2.0 response but holds an error object",
                stub.reply(200, &serde_json::json!({ "error": error }), Signed::AsSent),
            ),
            (
                "a 200 refusal with no signature headers",
                stub.reply(200, &refusal(1.into()), Signed::Not),
            ),
            (
                "a 200 refusal signed by another key",
                stub.reply(200, &refusal(1.into()), Signed::ByAnotherKey),
            ),
            (
                "a 200 refusal whose body changed after signing",
                stub.reply(200, &refusal(1.into()), Signed::BodyChangedAfter),
            ),
        ]
    }

    /// `Answered` is only the storage server's verified answer to this
    /// call: everything else is `NoAnswer`.
    #[test]
    fn only_the_servers_verified_answer_to_this_call_is_answered() {
        let stub = Stub::new();
        for (case, reply) in not_the_servers_answer(&stub) {
            let typed = stub.typed(&reply);
            assert!(
                matches!(typed, Err(StorageCallError::NoAnswer(_))),
                "{case}: {typed:?}"
            );
        }
        // Signed for another request, or for another session.
        let mut reply = stub.reply(200, &refusal(1.into()), Signed::AsSent);
        reply.request_id[0] ^= 1;
        assert!(matches!(
            stub.typed(&reply),
            Err(StorageCallError::NoAnswer(_))
        ));
        let mut reply = stub.reply(200, &refusal(1.into()), Signed::AsSent);
        reply.session.as_mut().unwrap().0 = "another-session".into();
        assert!(matches!(
            stub.typed(&reply),
            Err(StorageCallError::NoAnswer(_))
        ));
    }

    /// A rightly signed refusal in the storage server's exact shape is
    /// `Answered`, every member as sent; a rightly signed success is the
    /// call's value, and unsigned it is no answer.
    #[test]
    fn a_signed_refusal_is_answered_and_a_signed_success_is_the_value() {
        let stub = Stub::new();
        let reply = stub.reply(200, &refusal(1.into()), Signed::AsSent);
        let Err(StorageCallError::Answered(answer)) = stub.typed(&reply) else {
            panic!("the server answered")
        };
        assert_eq!(answer.code, Some(-32602));
        assert_eq!(
            answer.message.as_deref(),
            Some("Transaction 8d3d rejected by network (invalid tx)")
        );
        assert_eq!(answer.data_code(), Some("ERR_TX_REFUSED"));
        assert_eq!(answer.data_refusal(), Some("aborted"));
        assert_eq!(answer.data_txid(), Some("8d3d"));
        assert_eq!(answer.name.as_deref(), Some("WERR_INVALID_PARAMETER"));
        assert_eq!(answer.parameter.as_deref(), Some("tx"));
        assert_eq!(answer.error["isError"], true);
        assert_eq!(answer.error, refusal(1.into())["error"]);

        let success = serde_json::json!({"jsonrpc": "2.0", "id": 1,
                                         "result": {"accepted": true, "note": "abc"}});
        let reply = stub.reply(200, &success, Signed::AsSent);
        assert_eq!(stub.typed(&reply).unwrap(), success["result"]);
        for signed in [Signed::Not, Signed::ByAnotherKey, Signed::BodyChangedAfter] {
            let reply = stub.reply(200, &success, signed);
            let Err(StorageCallError::NoAnswer(AuthCloudflareError::TransportError(why))) =
                stub.typed(&reply)
            else {
                panic!("an unverified success is no answer")
            };
            assert!(why.starts_with("storage reply is not the server's verified answer"));
        }
    }

    /// The refund's calls act on the storage server's verified answer to
    /// this call alone; any other 2xx reply gives its action to abort and
    /// nothing else.
    #[cfg(feature = "refund")]
    #[test]
    fn a_refunds_call_reads_the_servers_verified_answer_alone() {
        let stub = Stub::new();
        let read = |reply: &RpcReply| reply.read_verified::<Value>(&stub.client);
        let success = serde_json::json!({"jsonrpc": "2.0", "id": 1,
                                         "result": {"reference": "cmVm", "zz": "abc"}});
        let signed = stub.reply(200, &success, Signed::AsSent);
        assert_eq!(read(&signed).unwrap(), success["result"]);
        let refused = read(&stub.reply(200, &refusal(1.into()), Signed::AsSent)).unwrap_err();
        assert_eq!(
            refused.data,
            Some(refusal(1.into())["error"]["data"].clone())
        );
        assert_eq!(refused.unverified_reference, None);

        let mut another_request = stub.reply(200, &success, Signed::AsSent);
        another_request.request_id[0] ^= 1;
        let mut another_session = stub.reply(200, &success, Signed::AsSent);
        another_session.session.as_mut().unwrap().0 = "another-session".into();
        let mut another_id = success.clone();
        another_id["id"] = 9.into();
        for (case, reply) in [
            ("no signature", stub.reply(200, &success, Signed::Not)),
            (
                "another key",
                stub.reply(200, &success, Signed::ByAnotherKey),
            ),
            (
                "a body changed after signing",
                stub.reply(200, &success, Signed::BodyChangedAfter),
            ),
            ("another request", another_request),
            ("another session", another_session),
            ("another call", stub.reply(200, &another_id, Signed::AsSent)),
            (
                "another 2xx status",
                stub.reply(201, &success, Signed::AsSent),
            ),
        ] {
            let failure = read(&reply).unwrap_err();
            let text = failure.error.to_string();
            assert!(
                matches!(failure.error, AuthCloudflareError::TransportError(_))
                    && text.contains("storage reply is not the server's verified answer: "),
                "{case}: {text}"
            );
            assert_eq!(failure.data, None, "{case}");
            assert_eq!(
                failure.unverified_reference.as_deref(),
                Some("cmVm"),
                "{case}"
            );
        }
        for signed in [Signed::Not, Signed::ByAnotherKey, Signed::BodyChangedAfter] {
            let failure = read(&stub.reply(200, &refusal(1.into()), signed)).unwrap_err();
            assert_eq!(failure.data, None);
            assert_eq!(failure.unverified_reference, None);
        }

        // Another status is the error it has always been, signed or not.
        for signed in [Signed::AsSent, Signed::Not] {
            let reply = stub.reply(502, &serde_json::json!({"m": 1}), signed);
            assert_eq!(
                read(&reply).unwrap_err().error.to_string(),
                reply.read::<Value>().unwrap_err().error.to_string()
            );
        }
    }

    /// A code and a cause this crate has never seen, and `input: null`:
    /// read, never refused.
    #[test]
    fn an_unknown_code_and_a_null_input_are_read() {
        let stub = Stub::new();
        let body = serde_json::json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32602,
            "message": "m", "data": {"code": "ERR_SOMETHING_NEW", "cause": "aCauseNotYetNamed",
            "txid": "t", "input": null, "extra": [1, 2]}}});
        let Err(StorageCallError::Answered(answer)) =
            stub.typed(&stub.reply(200, &body, Signed::AsSent))
        else {
            panic!("the server answered")
        };
        assert_eq!(answer.data_code(), Some("ERR_SOMETHING_NEW"));
        assert_eq!(answer.data_cause(), Some("aCauseNotYetNamed"));
        assert_eq!(answer.data_input(), None);
        assert_eq!(answer.data.as_ref().unwrap()["input"], Value::Null);
        assert_eq!(
            answer.data.as_ref().unwrap()["extra"],
            serde_json::json!([1, 2])
        );
    }

    /// `AuthCloudflareError::from` of the typed call's error is exactly
    /// the untyped call's error for the same reply, variant and text: a
    /// refusal, a non-2xx, a body that does not parse, an answer to another
    /// call, an unsigned reply.
    #[test]
    fn the_typed_error_gives_back_the_untyped_error_for_the_same_reply() {
        let stub = Stub::new();
        let mut replies = not_the_servers_answer(&stub);
        replies.push((
            "a signed refusal",
            stub.reply(200, &refusal(1.into()), Signed::AsSent),
        ));
        replies.push((
            "a signed 413",
            stub.reply(
                413,
                &serde_json::json!({"jsonrpc": "2.0", "id": 1,
                    "error": {"code": -32005, "message": "too large"}}),
                Signed::AsSent,
            ),
        ));
        replies.push((
            "a signed error whose code is not an integer",
            stub.reply(
                200,
                &serde_json::json!({"jsonrpc": "2.0", "id": 1,
                    "error": {"code": "x", "message": "m"}}),
                Signed::AsSent,
            ),
        ));
        replies.push((
            "a signed body that is not JSON",
            stub.reply(200, &Value::String("<html>".into()), Signed::AsSent),
        ));
        let mut truncated = stub.reply(200, &refusal(1.into()), Signed::AsSent);
        truncated.text.truncate(20);
        replies.push(("a truncated body", truncated));
        let mut html = stub.reply(502, &Value::Null, Signed::Not);
        html.text = "<html>bad gateway</html>".into();
        replies.push(("a gateway's page", html));
        for (case, reply) in &replies {
            let untyped = reply.read::<Value>().unwrap_err().error;
            let typed = AuthCloudflareError::from(stub.typed(reply).unwrap_err());
            assert_eq!(format!("{typed:?}"), format!("{untyped:?}"), "{case}");
        }
        // No reply at all: both calls answer the exchange's own error.
        let lost = || AuthCloudflareError::TransportError("Fetch error: dropped".into());
        assert_eq!(
            format!(
                "{:?}",
                AuthCloudflareError::from(StorageCallError::NoAnswer(lost()))
            ),
            format!("{:?}", lost())
        );
    }

    /// The untyped calls read a reply as they always have: the same error
    /// for every reply above, and the result of a success, signed or not.
    #[test]
    fn the_untyped_calls_read_as_they_always_have() {
        assert_eq!(
            read_rpc_answer::<Value>(1, 200, r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#)
                .unwrap()["ok"],
            true
        );
        let stub = Stub::new();
        let unsigned = stub.reply(
            200,
            &serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": 5}),
            Signed::Not,
        );
        assert_eq!(unsigned.read::<Value>().unwrap(), 5);
        for (status, body, expected) in [
            (
                502,
                "proof proxy",
                "TransportError(\"Storage server returned 502: proof proxy\")",
            ),
            (
                200,
                r#"{"jsonrpc":"2.0","id":9,"result":{}}"#,
                "TransportError(\"RPC response ID mismatch: expected 1, got 9\")",
            ),
            (
                200,
                r#"{"jsonrpc":"2.0","id":9,"error":{"code":-1,"message":"m"}}"#,
                "TransportError(\"RPC error: JSON-RPC error -1: m\")",
            ),
        ] {
            let error = read_rpc_answer::<Value>(1, status, body).unwrap_err().error;
            assert_eq!(format!("{error:?}"), expected);
        }
    }

    use super::*;

    // Note: Full integration tests require wasm32 target + network access.
    // These are structural tests only.

    #[test]
    fn test_create_client() {
        let wallet =
            bsv_sdk::wallet::ProtoWallet::new(Some(bsv_sdk::primitives::PrivateKey::random()));
        let client = WorkerStorageClient::new(wallet, "https://example.com");
        assert_eq!(client.endpoint_url, "https://example.com");
    }

    #[test]
    fn test_mainnet_url() {
        assert_eq!(
            WorkerStorageClient::MAINNET_URL,
            "https://storage.babbage.systems"
        );
    }

    #[test]
    fn test_testnet_url() {
        assert_eq!(
            WorkerStorageClient::TESTNET_URL,
            "https://staging-storage.babbage.systems"
        );
    }

    #[test]
    fn test_url_trailing_slash_stripped() {
        let wallet =
            bsv_sdk::wallet::ProtoWallet::new(Some(bsv_sdk::primitives::PrivateKey::random()));
        let client = WorkerStorageClient::new(wallet, "https://example.com/");
        assert_eq!(client.endpoint_url, "https://example.com");
    }

    // ===========================================
    // Session snapshot (persist/resume) tests
    // ===========================================

    fn test_client() -> WorkerStorageClient {
        let wallet =
            bsv_sdk::wallet::ProtoWallet::new(Some(bsv_sdk::primitives::PrivateKey::random()));
        WorkerStorageClient::new(wallet, "https://example.com")
    }

    fn test_snapshot() -> ClientSessionSnapshot {
        ClientSessionSnapshot {
            v: CLIENT_SESSION_SNAPSHOT_VERSION,
            our_nonce: "b64-our-nonce".to_string(),
            peer_nonce: "b64-peer-nonce".to_string(),
            server_identity_key: bsv_sdk::primitives::PrivateKey::random()
                .public_key()
                .to_hex(),
        }
    }

    #[test]
    fn test_session_snapshot_save_load_roundtrip() {
        let mut client = test_client();
        assert!(client.export_session().is_none());
        assert!(!client.session_was_resumed());

        let snap = test_snapshot();
        let server_key = snap.server_identity_key.clone();

        // JSON round-trip — exactly what the KV cache stores and reloads.
        let json = serde_json::to_string(&snap).unwrap();
        let parsed: ClientSessionSnapshot = serde_json::from_str(&json).unwrap();
        client.resume_session(parsed).unwrap();
        assert!(client.session_was_resumed());

        let exported = client.export_session().unwrap();
        assert_eq!(exported.v, CLIENT_SESSION_SNAPSHOT_VERSION);
        assert_eq!(exported.our_nonce, "b64-our-nonce");
        assert_eq!(exported.peer_nonce, "b64-peer-nonce");
        assert_eq!(exported.server_identity_key, server_key);
    }

    #[test]
    fn test_session_snapshot_contains_no_private_material() {
        // Guard: the persisted JSON must carry ONLY the four public fields.
        // A private key must never be serializable from a snapshot.
        let json = serde_json::to_value(test_snapshot()).unwrap();
        let obj = json.as_object().unwrap();
        let mut keys: Vec<&str> = obj.keys().map(|k| k.as_str()).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec!["our_nonce", "peer_nonce", "server_identity_key", "v"]
        );
    }

    #[test]
    fn test_resume_rejects_wrong_version() {
        let mut client = test_client();
        let mut snap = test_snapshot();
        snap.v = CLIENT_SESSION_SNAPSHOT_VERSION + 1;
        assert!(client.resume_session(snap).is_err());
        assert!(client.export_session().is_none());
        assert!(!client.session_was_resumed());
    }

    #[test]
    fn test_resume_rejects_bad_server_key() {
        let mut client = test_client();
        let mut snap = test_snapshot();
        snap.server_identity_key = "not-a-pubkey".to_string();
        assert!(client.resume_session(snap).is_err());
        assert!(client.export_session().is_none());
    }

    #[test]
    fn test_resume_rejects_empty_nonces() {
        let mut client = test_client();
        let mut snap = test_snapshot();
        snap.peer_nonce = String::new();
        assert!(client.resume_session(snap).is_err());

        let mut snap = test_snapshot();
        snap.our_nonce = String::new();
        assert!(client.resume_session(snap).is_err());
    }

    #[test]
    fn test_auth_layer_rejection_classifier() {
        // 401/403 = auth middleware rejection, always pre-dispatch.
        assert!(WorkerStorageClient::is_auth_layer_rejection(401, ""));
        assert!(WorkerStorageClient::is_auth_layer_rejection(
            401,
            r#"{"status":"error","code":"ERR_SESSION_NOT_FOUND","description":"No authenticated session found"}"#
        ));
        assert!(WorkerStorageClient::is_auth_layer_rejection(403, ""));

        // 500 carrying process_auth Display strings = pre-dispatch too.
        assert!(WorkerStorageClient::is_auth_layer_rejection(
            500,
            "Invalid authentication: Invalid message signature"
        ));
        assert!(WorkerStorageClient::is_auth_layer_rejection(
            500,
            "Session not found: 02abc"
        ));

        // Handler-side / other failures must NOT be retried.
        assert!(!WorkerStorageClient::is_auth_layer_rejection(
            500,
            "D1_ERROR: database is locked"
        ));
        assert!(!WorkerStorageClient::is_auth_layer_rejection(
            400,
            "bad request"
        ));
        assert!(!WorkerStorageClient::is_auth_layer_rejection(200, "ok"));
        assert!(!WorkerStorageClient::is_auth_layer_rejection(
            404,
            "not found"
        ));
    }
}
