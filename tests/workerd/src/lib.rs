//! The conformance kit of `bsv_middleware_core::store::conformance` over
//! HTTP, against the adapter's `D1PrefixStore` and `D1ClaimStore` on a real
//! D1 binding (`CLAIMS`). `BROKEN` is a D1 binding with no table: the fault
//! switch routes claims there, so a fault is a real D1 error.
//!
//! - `GET /kit?ns=` runs every law of both stores in this isolate.
//! - `GET /kit-wrong?ns=` runs the two concurrent prefix laws against a
//!   store that reads with one statement, awaits, then writes with another.
//! - `POST /claim?prefix=&txid=` is one `D1PrefixStore` claim.
//! - `POST /claim-key?key=` is one `D1ClaimStore` claim.
//! - `POST /late-release?prefix=&txid=` takes, releases, re-takes by a
//!   second attempt, releases the first attempt's hold again (made from its
//!   parts), then claims once more: the second attempt still holds.
//! - `POST /agents?prefix=&key=` takes `prefix` through the token-carrying
//!   take and claims `key` as a plain nonce, and reads back both rows'
//!   `agent`.
//! - `POST /plain-labels?prefix=&txid=` runs, for each of two labels, the
//!   token-less claim, the release with no token, and the claim again: a
//!   label ending in `#` and 32 lowercase hex characters, and one holding
//!   `#` elsewhere.
//! - `GET /node-word` runs, in this isolate, the core's payment kit
//!   (`bsv_middleware_core::conformance::payment::run`): every rule of the
//!   node's word that decides a spend by the era or the forks, the two
//!   locks the eras read differently on an unproven coin, the stack's
//!   coin-era rows (each row's verdict, the eras its coin is read under and
//!   the spend height judged at), a proof's root not carried, carried and
//!   not answered, and properties (i) and (ii); through the door that takes
//!   the server's key and through the door that takes the expected script;
//!   and answers each verdict beside the one wanted, and how many cases the
//!   two doors answered alike.
//! - `GET /script-memory` runs, in this isolate, the checks of the memory a
//!   script's run is allowed by default (`core/tests/support/script_memory.rs`,
//!   the ones the core's tests run natively), and answers each with its
//!   figures, what the library counts for an instruction here, and the bytes
//!   of the isolate's linear memory after them (it never shrinks: the most
//!   they held).
//! - `GET /before-genesis` runs, in this isolate, the payments over a coin made
//!   before Genesis and the coins nearest it
//!   (`core/tests/support/before_genesis.rs`), and answers each beside the
//!   answer wanted.

use std::cell::Cell;

use bsv_middleware_cloudflare::payment_claims::{
    claim_payment_nonce, claim_payment_prefix, take_payment_prefix, D1ClaimStore, D1PrefixStore,
    PAYMENT_CLAIMS_SCHEMA,
};
use bsv_middleware_core::conformance::payment::{self, class_of, Case};
use bsv_middleware_core::store::conformance::{self, LegacySeeder, Report, Violation};
use bsv_middleware_core::{
    verify_brc29_payment_stream_with_limits, verify_brc29_script_payment_stream_with_limits,
    SliceSource,
};
use bsv_middleware_core::{
    ClaimStore, HoldRelease, PaymentPrefixStore, PrefixClaim, PrefixHold, PrefixTake, StoreError,
};
use serde_json::{json, Value};
use worker::{event, Context, D1Database, Env, Request, Response, Result};

#[path = "../../../core/tests/support/before_genesis.rs"]
mod before_genesis;
#[path = "../../../core/tests/support/script_memory.rs"]
mod script_memory;

/// Routes to the good store, or to the same store over `BROKEN` while on.
struct Switched<T> {
    on: Cell<bool>,
    good: T,
    bad: T,
}

impl<T: PaymentPrefixStore> PaymentPrefixStore for Switched<T> {
    async fn claim_prefix(
        &self,
        prefix: &str,
        txid: &str,
        agent: &str,
    ) -> std::result::Result<PrefixClaim, StoreError> {
        if self.on.get() {
            self.bad.claim_prefix(prefix, txid, agent).await
        } else {
            self.good.claim_prefix(prefix, txid, agent).await
        }
    }

    async fn release_prefix(
        &self,
        prefix: &str,
        txid: &str,
    ) -> std::result::Result<(), StoreError> {
        #[allow(deprecated)]
        if self.on.get() {
            self.bad.release_prefix(prefix, txid).await
        } else {
            self.good.release_prefix(prefix, txid).await
        }
    }

    async fn take_prefix(
        &self,
        prefix: &str,
        txid: &str,
        agent: &str,
    ) -> std::result::Result<PrefixTake, StoreError> {
        if self.on.get() {
            self.bad.take_prefix(prefix, txid, agent).await
        } else {
            self.good.take_prefix(prefix, txid, agent).await
        }
    }

    async fn release_hold(&self, hold: PrefixHold) -> std::result::Result<HoldRelease, StoreError> {
        if self.on.get() {
            self.bad.release_hold(hold).await
        } else {
            self.good.release_hold(hold).await
        }
    }
}

impl<T: ClaimStore> ClaimStore for Switched<T> {
    async fn claim(&self, key: &str, agent: &str) -> std::result::Result<bool, StoreError> {
        if self.on.get() {
            self.bad.claim(key, agent).await
        } else {
            self.good.claim(key, agent).await
        }
    }

    async fn release(&self, key: &str) -> std::result::Result<(), StoreError> {
        if self.on.get() {
            self.bad.release(key).await
        } else {
            self.good.release(key).await
        }
    }
}

/// Reads the binding with one statement, awaits it, then writes with a
/// second statement: a key-value namespace's shape on D1.
struct ReadThenWrite<'a>(&'a D1Database);

fn d1(e: worker::Error) -> StoreError {
    StoreError::new(e.to_string())
}

impl PaymentPrefixStore for ReadThenWrite<'_> {
    async fn claim_prefix(
        &self,
        prefix: &str,
        txid: &str,
        agent: &str,
    ) -> std::result::Result<PrefixClaim, StoreError> {
        let row = self
            .0
            .prepare("SELECT txid FROM payment_claims WHERE nonce = ?1")
            .bind(&[prefix.into()])
            .map_err(d1)?
            .first::<Value>(None)
            .await
            .map_err(d1)?;
        match row
            .as_ref()
            .map(|r| r.get("txid").cloned().unwrap_or(Value::Null))
        {
            Some(Value::String(bound)) if bound == txid => Ok(PrefixClaim::SameTransaction),
            Some(Value::String(_)) => Ok(PrefixClaim::OtherTransaction),
            Some(_) => Ok(PrefixClaim::Unknown),
            None => {
                self.0
                    .prepare(
                        "INSERT OR REPLACE INTO payment_claims (nonce, agent, created_at, txid, released) \
                         VALUES (?1, ?2, unixepoch(), ?3, 0)",
                    )
                    .bind(&[prefix.into(), agent.into(), txid.into()])
                    .map_err(d1)?
                    .run()
                    .await
                    .map_err(d1)?;
                Ok(PrefixClaim::Won)
            }
        }
    }

    async fn release_prefix(
        &self,
        _prefix: &str,
        _txid: &str,
    ) -> std::result::Result<(), StoreError> {
        Ok(())
    }
}

fn report_json(answer: std::result::Result<Report, Violation>) -> Value {
    match answer {
        Ok(report) => json!({
            "pass": true,
            "checked": report.checked.iter().map(|(law, n)| json!([law, n])).collect::<Vec<_>>(),
            "skipped": report.skipped,
        }),
        Err(v) => violation_json(&v),
    }
}

fn violation_json(v: &Violation) -> Value {
    json!({
        "pass": false,
        "law": v.law,
        "n": v.n,
        "schedule": v.schedule.map(|s| s.to_string()),
        "detail": v.detail,
    })
}

async fn schema(db: &D1Database) -> Result<()> {
    db.prepare(PAYMENT_CLAIMS_SCHEMA).run().await?;
    Ok(())
}

fn param(req: &Request, name: &str) -> Result<String> {
    req.url()?
        .query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
        .ok_or_else(|| worker::Error::RustError(format!("missing ?{name}=")))
}

#[event(fetch)]
async fn fetch(req: Request, env: Env, _ctx: Context) -> Result<Response> {
    let db = env.d1("CLAIMS")?;
    schema(&db).await?;
    let path = req.path();
    match path.as_str() {
        "/kit" => {
            let ns = param(&req, "ns")?;
            let broken = env.d1("BROKEN")?;
            let prefixes = Switched {
                on: Cell::new(false),
                good: D1PrefixStore(&db),
                bad: D1PrefixStore(&broken),
            };
            let switch = |on: bool| prefixes.on.set(on);
            let seed: &LegacySeeder<'_> = &|prefix: String| {
                let db = &db;
                Box::pin(async move {
                    claim_payment_nonce(db, &prefix, "legacy")
                        .await
                        .map(|_| ())
                        .map_err(StoreError::new)
                })
            };
            let prefix = conformance::prefix_store(&prefixes, &ns)
                .fault(&switch)
                .legacy(seed)
                .run()
                .await;
            let claims = Switched {
                on: Cell::new(false),
                good: D1ClaimStore(&db),
                bad: D1ClaimStore(&broken),
            };
            let claim_switch = |on: bool| claims.on.set(on);
            let claim = conformance::claim_store(&claims, &ns)
                .fault(&claim_switch)
                .run()
                .await;
            Response::from_json(
                &json!({ "prefix": report_json(prefix), "claim": report_json(claim) }),
            )
        }
        "/kit-wrong" => {
            let ns = param(&req, "ns")?;
            let store = ReadThenWrite(&db);
            let mut out = Vec::new();
            for &n in conformance::SIZES {
                for answer in [
                    conformance::prefix_one_transaction(&store, &ns, n).await,
                    conformance::prefix_many_transactions(&store, &ns, n).await,
                ] {
                    out.push(match answer {
                        Ok(()) => json!({ "pass": true, "n": n }),
                        Err(v) => violation_json(&v),
                    });
                }
            }
            Response::from_json(&json!({ "laws": out }))
        }
        "/claim" => {
            let (prefix, txid) = (param(&req, "prefix")?, param(&req, "txid")?);
            let answer = D1PrefixStore(&db).claim_prefix(&prefix, &txid, "kit").await;
            Response::from_json(&match answer {
                Ok(word) => json!({ "word": format!("{word:?}") }),
                Err(e) => json!({ "fault": e.to_string() }),
            })
        }
        "/claim-key" => {
            let key = param(&req, "key")?;
            let answer = D1ClaimStore(&db).claim(&key, "kit").await;
            Response::from_json(&match answer {
                Ok(won) => json!({ "won": won }),
                Err(e) => json!({ "fault": e.to_string() }),
            })
        }
        "/late-release" => {
            let (prefix, txid) = (param(&req, "prefix")?, param(&req, "txid")?);
            let store = D1PrefixStore(&db);
            let fault = |e: StoreError| worker::Error::RustError(e.to_string());
            let mut words = Vec::new();
            let PrefixTake::Held { claim, hold: first } = store
                .take_prefix(&prefix, &txid, "first")
                .await
                .map_err(fault)?
            else {
                return Response::error("the first take did not hold", 500);
            };
            words.push(format!("{claim:?}"));
            let token = first.token().expect("a D1 hold carries its token");
            words.push(format!(
                "{:?}",
                store.release_hold(first).await.map_err(fault)?
            ));
            let second = store
                .take_prefix(&prefix, &txid, "second")
                .await
                .map_err(fault)?;
            words.push(format!("{:?}", second.claim()));
            let late = PrefixHold::new(prefix.as_str(), txid.as_str(), token);
            words.push(format!(
                "{:?}",
                store.release_hold(late).await.map_err(fault)?
            ));
            let third = store
                .claim_prefix(&prefix, &txid, "third")
                .await
                .map_err(fault)?;
            words.push(format!("{third:?}"));
            Response::from_json(&json!({ "words": words }))
        }
        "/agents" => {
            let (prefix, key) = (param(&req, "prefix")?, param(&req, "key")?);
            let txid = "cd".repeat(32);
            let take = take_payment_prefix(&db, &prefix, &txid, "door-label")
                .await
                .map_err(worker::Error::RustError)?;
            let PrefixTake::Held { hold, .. } = take else {
                return Response::error("the take did not hold", 500);
            };
            claim_payment_nonce(&db, &key, "host:own-state#1")
                .await
                .map_err(worker::Error::RustError)?;
            // A token take on the plain nonce row: it rewrites nothing.
            let on_plain = take_payment_prefix(&db, &key, &txid, "door-label")
                .await
                .map_err(worker::Error::RustError)?;
            let rows = db
                .prepare("SELECT nonce, agent FROM payment_claims WHERE nonce IN (?1, ?2) ORDER BY nonce")
                .bind(&[prefix.as_str().into(), key.as_str().into()])?
                .all()
                .await?
                .results::<Value>()?;
            Response::from_json(&json!({
                "token": hold.token().map(|t| t.to_hex()),
                "onPlain": format!("{:?}", on_plain.claim()),
                "rows": rows,
            }))
        }
        "/plain-labels" => {
            let (prefix, txid) = (param(&req, "prefix")?, param(&req, "txid")?);
            let mut words = Vec::new();
            for (n, label) in [format!("door#{}", "0".repeat(32)), "host#1".to_string()]
                .iter()
                .enumerate()
            {
                let prefix = format!("{prefix}/{n}");
                let mut said = Vec::new();
                for step in 0..3 {
                    let word = if step == 1 {
                        #[allow(deprecated)]
                        let released = D1PrefixStore(&db).release_prefix(&prefix, &txid).await;
                        format!("{released:?}")
                    } else {
                        match claim_payment_prefix(&db, &prefix, &txid, label).await {
                            Ok(claim) => format!("{claim:?}"),
                            Err(why) => format!("refused: {why}"),
                        }
                    };
                    said.push(word);
                }
                words.push(said);
            }
            Response::from_json(&json!({ "words": words }))
        }
        "/node-word" => {
            // The core's payment kit, run in this isolate through the door
            // that takes the server's key and through the door that takes
            // the expected script, each over the case's own header source.
            let by_key = payment::run(|case: Case| async move {
                let headers = case.headers();
                let answer = verify_brc29_payment_stream_with_limits(
                    payment::SERVER_KEY,
                    &payment::sender(),
                    payment::PREFIX,
                    payment::SUFFIX,
                    &mut SliceSource::new(&case.bytes),
                    case.output_index,
                    case.price,
                    Some(&headers),
                    None,
                    None,
                    None,
                )
                .await;
                match answer {
                    Ok(answer) => class_of(&answer),
                    Err(fault) => payment::Class::Other(format!("fault: {fault:?}")),
                }
            })
            .await;
            let by_script = payment::run(|case: Case| async move {
                let headers = case.headers();
                let answer = verify_brc29_script_payment_stream_with_limits(
                    &case.expected_script,
                    &mut SliceSource::new(&case.bytes),
                    case.output_index,
                    case.price,
                    Some(&headers),
                    None,
                    None,
                    None,
                )
                .await;
                match answer {
                    Ok(answer) => class_of(&answer.map_err(|r| r.verdict)),
                    Err(fault) => payment::Class::Other(format!("fault: {fault:?}")),
                }
            })
            .await;
            let mut out = Vec::new();
            let mut doors = 0;
            for (k, s) in by_key.outcomes.iter().zip(&by_script.outcomes) {
                if k.got == s.got {
                    doors += 1;
                }
                out.push(json!({
                    "group": k.group,
                    "name": k.name,
                    "got": k.got.to_string(),
                    "want": k.want,
                    "holds": k.holds && s.holds,
                }));
            }
            Response::from_json(&json!({ "cases": out, "doors": doors }))
        }
        "/script-memory" => {
            let checks: Vec<Value> = script_memory::checks()
                .await
                .into_iter()
                .map(|c| json!({ "name": c.name, "holds": c.holds, "detail": c.detail }))
                .collect();
            Response::from_json(&json!({
                "instruction": script_memory::INSTRUCTION,
                "linearMemory": core::arch::wasm32::memory_size(0) * 65_536,
                "checks": checks,
            }))
        }
        "/before-genesis" => {
            let answers: Vec<Value> = before_genesis::answers()
                .await
                .into_iter()
                .map(|(name, got, want)| json!({ "name": name, "got": got, "want": want }))
                .collect();
            Response::from_json(&json!({ "answers": answers }))
        }
        _ => Response::error("not found", 404),
    }
}
