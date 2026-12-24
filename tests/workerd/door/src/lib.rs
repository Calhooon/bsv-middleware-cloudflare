//! The door the reference's own client drives (`../reference-client.mjs`).
//!
//! `ROLE = "door"`: this crate's auth door (`process_auth`, sessions in the
//! `AUTH_SESSIONS` KV) in front of its stock payment door
//! (`process_payment_with_storage_signed_and_body`, prefixes in `PREFIXES`),
//! at 100 satoshis a request. The door's wallet is a remote storage server at
//! `https://storage.test`, reached through the outbound service (the
//! `storage` Worker). Each route names the stub storage's answer through the
//! payment's label:
//! - `/paid`: newly accepted;
//! - `/paid-not-accepted`: `accepted: false`;
//! - `/paid-wallet-error`: a JSON-RPC error (the wallet throws);
//! - `/paid-merge`: `accepted: true, isMerge: true` (the wallet already holds
//!   the transaction);
//! - `/paid-store-down`: the prefix store faults on every claim.
//!
//! With `SESSIONS = "durable-object"` the door keeps its sessions in the
//! Durable Object store (`process_auth_do`, the class bound as
//! `AUTH_SESSION_STORE`).
//!
//! - `/client/<label>` (no auth at the door): this crate's storage client
//!   calls the stub storage's `internalizeAction` directly, with `<label>`
//!   as the payment's label, and answers what its typed call gave: `refused`
//!   (the storage server's refusal of a payment), `unknown-code` (a code and
//!   a cause never seen, `input: null`), `dropped` (the stub drops the
//!   connection after reading the request), `accepted` (a success), and
//!   replies that are not the server's verified answer to the call:
//!   `status-502`, `other-id`, `null-id`, `not-rpc`, `unsigned`,
//!   `other-key`, `body-changed`.
//!
//! - `/header-service?url=<url>` (no auth at the door): the exported payment
//!   check on one good payment, its header service built by
//!   `HostHeaderService::resolve` from the binding `HEADERS` and `<url>`;
//!   answers the satoshis taken, or the refusal's status, code and text, and
//!   the wait the header service asked where it asked one (`retryAfter`).
//!   `/header-service/source?url=<url>` is the same through the byte source's
//!   check. `/header-service/payment` answers the height and root of the
//!   payment's proof, and of each of its proofs. `heights=<n>` in any of the
//!   three queries makes it a payment proven at `n` heights, one without it
//!   (`../header-service.mjs` drives the three).
//!
//! Each route keeps its prefixes in KV (`KvPrefixStore`); under `/d1/` the
//! same routes keep them in D1 (`D1PrefixStore`, the `CLAIMS` binding).
//!
//! A served request answers 200, signed, with the payment's satoshis and the
//! request's own payload as the handler reads it.
//!
//! `ROLE = "storage"`: a stub wallet storage server behind this crate's auth
//! door: `makeAvailable`, `findOrInsertUser`, and `internalizeAction`
//! answered by the payment's first label. It holds no coins and checks
//! nothing: it stands where a wallet would.

use bsv_middleware_cloudflare::{
    accept_verdict, process_auth, process_auth_do, process_payment_with_storage_signed_and_body, sign_json_response,
    verify_brc29_payment_source_with_header_service, verify_brc29_payment_verdict,
    AuthMiddlewareOptions, AuthResult, D1PrefixStore, HostHeaderService, KvPrefixStore,
    KvSessionStorage, PaymentMiddlewareOptions, PaymentResult, PaymentVerifyError,
    StorageCallError, WorkerStorageClient, PAYMENT_CLAIMS_SCHEMA,
};
// The Durable Object class of the session store, exported by this Worker.
pub use bsv_middleware_cloudflare::AuthSessionStore;
use bsv_middleware_core::conformance::payment as kit;
use bsv_middleware_core::{PaymentPrefixStore, PrefixClaim, SliceSource, StoreError};
use serde_json::{json, Value};
use worker::{event, Context, Env, Request, Response, Result};

const PRICE: u64 = 100;

/// A test key: one byte written 32 times, as hex. The door's is 0x11, the
/// stub storage's 0x22: test keys that hold nothing.
fn test_key(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

/// A prefix store whose every claim faults: the store unavailable.
struct Down;

impl PaymentPrefixStore for Down {
    async fn claim_prefix(
        &self,
        _prefix: &str,
        _txid: &str,
        _agent: &str,
    ) -> std::result::Result<PrefixClaim, StoreError> {
        Err(StoreError::new("the store is down"))
    }
    async fn release_prefix(
        &self,
        _prefix: &str,
        _txid: &str,
    ) -> std::result::Result<(), StoreError> {
        Err(StoreError::new("the store is down"))
    }
}

fn auth_options(key: &str) -> AuthMiddlewareOptions {
    AuthMiddlewareOptions {
        server_private_key: key.to_string(),
        ..Default::default()
    }
}

fn to_worker(e: impl std::fmt::Display) -> worker::Error {
    worker::Error::RustError(e.to_string())
}

#[event(fetch)]
async fn fetch(req: Request, env: Env, _ctx: Context) -> Result<Response> {
    let role = env.var("ROLE").map(|v| v.to_string()).unwrap_or_default();
    if role == "storage" {
        storage(req, &env).await
    } else {
        door(req, &env).await
    }
}

/// The storage client's typed error for one `internalizeAction` the stub
/// answers by `label`, as JSON: which side failed and what the answer
/// carried.
async fn client_call(label: &str) -> Result<Response> {
    let key = bsv_sdk::primitives::PrivateKey::from_hex(&test_key(0x11)).map_err(to_worker)?;
    let wallet = bsv_sdk::wallet::ProtoWallet::new(Some(key));
    let mut client = WorkerStorageClient::new(wallet, "https://storage.test");
    let answer = client
        .internalize_action_typed(
            json!({ "identityKey": "00", "userId": 1 }),
            json!({ "tx": [1, 2, 3], "outputs": [], "description": "typed error", "labels": [label] }),
        )
        .await;
    Response::from_json(&match answer {
        Ok(result) => json!({ "ok": result }),
        Err(StorageCallError::Answered(answer)) => json!({
            "side": "answered",
            "code": answer.code,
            "message": answer.message,
            "dataCode": answer.data_code(),
            "dataCause": answer.data_cause(),
            "dataRefusal": answer.data_refusal(),
            "dataTxid": answer.data_txid(),
            "dataInput": answer.data_input(),
            "data": answer.data,
            "name": answer.name,
            "parameter": answer.parameter,
        }),
        Err(StorageCallError::NoAnswer(error)) => json!({
            "side": "no-answer",
            "error": error.to_string(),
        }),
    })
}

/// A good payment by the core's payment kit: its coin the last of a line of
/// `heights` transactions, each proven at a height of its own from 900,000
/// up, so the check asks those heights' roots and then the tip's height.
fn payment(heights: u32) -> kit::Built {
    let shape: Vec<kit::Tx> = (0..heights)
        .map(|k| kit::Tx {
            inputs: k.checked_sub(1).map(|p| p as usize).into_iter().collect(),
            proven: Some(900_000 + k),
        })
        .collect();
    kit::build(&shape, shape.len() - 1, &kit::Spend::plain(&kit::ANY_ERA))
}

/// `name` in the request's query.
fn query(req: &Request, name: &str) -> Result<Option<String>> {
    Ok(req
        .url()?
        .query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned()))
}

/// The payment the request's query names: one height without `heights`.
fn payment_of(req: &Request) -> Result<kit::Built> {
    let heights = query(req, "heights")?.and_then(|n| n.parse().ok());
    Ok(payment(heights.unwrap_or(1).max(1)))
}

async fn header_service_door(req: &Request, env: &Env) -> Result<Response> {
    let url = query(req, "url")?;
    let refused = |error: PaymentVerifyError| {
        let (status, code) = error.response_class();
        let mut answer = json!({ "status": status, "code": code, "text": error.to_string() });
        if let Some(seconds) = error.retry_after_seconds() {
            answer["retryAfter"] = json!(seconds);
        }
        Response::from_json(&answer)
    };
    let service = match HostHeaderService::resolve(env, "HEADERS", url.as_deref()) {
        Ok(service) => service,
        Err(error) => return refused(error),
    };
    let bytes = payment_of(req)?.bytes;
    let answer = if req.path() == "/header-service/source" {
        verify_brc29_payment_source_with_header_service(
            kit::SERVER_KEY,
            &kit::sender(),
            kit::PREFIX,
            kit::SUFFIX,
            &mut SliceSource::new(&bytes),
            0,
            kit::PRICE,
            Some(&service),
            None,
            None,
            None,
        )
        .await
        .map(|verified| verified.satoshis)
    } else {
        verify_brc29_payment_verdict(
            kit::SERVER_KEY,
            &kit::sender(),
            kit::PREFIX,
            kit::SUFFIX,
            &bytes,
            0,
            kit::PRICE,
            Some(&service),
        )
        .await
        .and_then(accept_verdict)
    };
    match answer {
        Ok(satoshis) => Response::from_json(&json!({ "status": 200, "satoshis": satoshis })),
        Err(error) => refused(error),
    }
}

async fn door(req: Request, env: &Env) -> Result<Response> {
    match req.path().as_str() {
        "/header-service" | "/header-service/source" => {
            return header_service_door(&req, env).await
        }
        "/header-service/payment" => {
            let roots = payment_of(&req)?.roots;
            let (height, root) = &roots[0];
            return Response::from_json(&json!({ "height": height, "root": root, "roots": roots }));
        }
        "/client/refused" => return client_call("tx-refused").await,
        "/client/dropped" => return client_call("drop").await,
        path if path.starts_with("/client/") => {
            return client_call(&path["/client/".len()..]).await
        }
        _ => {}
    }
    let options = auth_options(&test_key(0x11));
    let sessions = env.var("SESSIONS").map(|v| v.to_string());
    let auth = if sessions.is_ok_and(|kind| kind == "durable-object") {
        process_auth_do(req, env, &options, "AUTH_SESSION_STORE").await
    } else {
        process_auth(req, env, &options).await
    };
    let (context, request, session, body) = match auth.map_err(to_worker)? {
        AuthResult::Response(response) => return Ok(response),
        AuthResult::Authenticated {
            context,
            request,
            session,
            body,
        } => (context, request, session, body),
    };
    let Some(session) = session else {
        return Response::error("no session", 500);
    };
    let path = request.path();
    let (d1, route) = match path.strip_prefix("/d1") {
        Some(route) => (true, route.to_string()),
        None => (false, path.clone()),
    };
    let label = match route.as_str() {
        "/paid" => "accept",
        "/paid-not-accepted" => "not-accepted",
        "/paid-wallet-error" => "wallet-error",
        "/paid-merge" => "merge",
        "/paid-store-down" => "accept",
        _ => return Response::error("no such route", 404),
    };
    let options = PaymentMiddlewareOptions::with_storage_url(
        test_key(0x11),
        |_: &Request| PRICE,
        "https://storage.test".to_string(),
    )
    .with_labels(vec![label.to_string()]);
    let sessions = KvSessionStorage::new(env.kv("PREFIXES")?, "prefix", 3600);
    let store = KvPrefixStore(&sessions);
    let (result, payload) = if route == "/paid-store-down" {
        process_payment_with_storage_signed_and_body(
            &request, body, &context, &options, &Down, &session,
        )
        .await
    } else if d1 {
        let db = env.d1("CLAIMS")?;
        db.exec(PAYMENT_CLAIMS_SCHEMA).await?;
        process_payment_with_storage_signed_and_body(
            &request,
            body,
            &context,
            &options,
            &D1PrefixStore(&db),
            &session,
        )
        .await
    } else {
        process_payment_with_storage_signed_and_body(
            &request, body, &context, &options, &store, &session,
        )
        .await
    }
    .map_err(to_worker)?;
    match result {
        PaymentResult::Required(response) | PaymentResult::Failed(response) => Ok(response),
        PaymentResult::Free => Response::error("not free", 500),
        PaymentResult::Verified(paid) => sign_json_response(
            &json!({
                "paid": paid.satoshis_paid,
                "body": String::from_utf8_lossy(&payload.body),
                "contentType": payload.content_type,
            }),
            200,
            &[(
                "x-bsv-payment-satoshis-paid".to_string(),
                paid.satoshis_paid.to_string(),
            )],
            &session,
        )
        .map_err(to_worker),
    }
}

/// The storage server's refusal of a payment, as it writes it, to `id`.
fn refusal(id: Value) -> Value {
    json!({
        "jsonrpc": "2.0", "id": id,
        "error": {
            "code": -32602,
            "message": "Transaction 8d3d4cdd rejected by network (invalid tx)",
            "data": { "code": "ERR_TX_REFUSED", "refusal": "aborted", "txid": "8d3d4cdd" },
            "isError": true,
            "name": "WERR_INVALID_PARAMETER",
            "parameter": "tx"
        }
    })
}

/// The replies to an `internalizeAction` that are not the server's verified
/// answer to the call, by the payment's label; each signed by this crate's
/// own `sign_json_response` unless the label says otherwise.
async fn not_the_answer(
    call: &Value,
    session: &bsv_middleware_cloudflare::AuthSession,
) -> Result<Option<Response>> {
    let id = call["id"].clone();
    let error = json!({ "code": -32000, "message": "upstream timed out", "data": { "code": "ERR_TX_REFUSED" } });
    let label = call["params"][1]["labels"][0].as_str().unwrap_or_default();
    let reply = match label {
        "status-502" => sign_json_response(&json!({ "error": error }), 502, &[], session),
        "other-id" => sign_json_response(
            &refusal(json!(id.as_u64().unwrap_or(0) + 100)),
            200,
            &[],
            session,
        ),
        "null-id" => sign_json_response(&refusal(Value::Null), 200, &[], session),
        "not-rpc" => sign_json_response(&json!({ "error": error }), 200, &[], session),
        "unsigned" => return Ok(Some(Response::from_json(&refusal(id))?)),
        "other-key" => {
            let mut other = session.clone();
            other.server_private_key = test_key(0x33);
            sign_json_response(&refusal(id), 200, &[], &other)
        }
        "body-changed" => {
            let mut signed =
                sign_json_response(&refusal(id), 200, &[], session).map_err(to_worker)?;
            let headers = signed.headers().clone();
            let changed = signed.text().await?.replace("aborted", "abortee");
            return Ok(Some(Response::ok(changed)?.with_headers(headers)));
        }
        _ => return Ok(None),
    };
    reply.map(Some).map_err(to_worker)
}

async fn storage(req: Request, env: &Env) -> Result<Response> {
    let (session, body) = match process_auth(req, env, &auth_options(&test_key(0x22)))
        .await
        .map_err(to_worker)?
    {
        AuthResult::Response(response) => return Ok(response),
        AuthResult::Authenticated { session, body, .. } => (session, body),
    };
    let Some(session) = session else {
        return Response::error("no session", 500);
    };
    let call: Value = serde_json::from_slice(&body).map_err(to_worker)?;
    let id = call["id"].clone();
    if let Some(reply) = not_the_answer(&call, &session).await? {
        return Ok(reply);
    }
    let answer = match call["method"].as_str().unwrap_or_default() {
        "makeAvailable" => json!({ "jsonrpc": "2.0", "id": id, "result": { "chain": "main" } }),
        "findOrInsertUser" => {
            json!({ "jsonrpc": "2.0", "id": id, "result": { "user": { "userId": 1 }, "isNew": false, "userId": 1 } })
        }
        "internalizeAction" => match call["params"][1]["labels"][0].as_str() {
            Some("not-accepted") => {
                json!({ "jsonrpc": "2.0", "id": id, "result": { "accepted": false } })
            }
            Some("wallet-error") => json!({
                "jsonrpc": "2.0", "id": id,
                "error": { "code": -32000, "message": "the stub storage refuses this payment" }
            }),
            Some("merge") => {
                json!({ "jsonrpc": "2.0", "id": id, "result": { "accepted": true, "isMerge": true } })
            }
            // The wallet storage server's refusal of a payment, as it writes it.
            Some("tx-refused") => json!({
                "jsonrpc": "2.0", "id": id,
                "error": {
                    "code": -32602,
                    "message": "Transaction 8d3d4cdd rejected by network (invalid tx)",
                    "data": { "code": "ERR_TX_REFUSED", "refusal": "aborted", "txid": "8d3d4cdd" },
                    "isError": true,
                    "name": "WERR_INVALID_PARAMETER",
                    "parameter": "tx"
                }
            }),
            Some("unknown-code") => json!({
                "jsonrpc": "2.0", "id": id,
                "error": {
                    "code": -32602,
                    "message": "a refusal this client has never seen",
                    "data": { "code": "ERR_NOT_YET_NAMED", "cause": "aCauseNotYetNamed", "txid": "8d3d4cdd", "input": null },
                    "isError": true,
                    "name": "WERR_INVALID_PARAMETER",
                    "parameter": "tx"
                }
            }),
            // The request was read; the connection is dropped, no answer.
            Some("drop") => {
                env.kv("AUTH_SESSIONS")?
                    .put("dropped-after-read", "1")?
                    .execute()
                    .await?;
                return Err(worker::Error::RustError(
                    "the stub drops the connection".into(),
                ));
            }
            _ => {
                json!({ "jsonrpc": "2.0", "id": id, "result": { "accepted": true, "isMerge": false } })
            }
        },
        other => json!({
            "jsonrpc": "2.0", "id": id,
            "error": { "code": -32601, "message": format!("no method {other}") }
        }),
    };
    sign_json_response(&answer, 200, &[], &session).map_err(to_worker)
}
