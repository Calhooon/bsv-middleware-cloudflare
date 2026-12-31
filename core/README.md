# bsv-middleware-core

The runtime-free rules of BSV BRC-103/104 authentication and BRC-29 payment verification: what a server must
compute and decide, with no transport, no store, no clock and no network of its own. A host crate adapts these
rules to its runtime; `bsv-middleware-cloudflare` 0.9.0 is the Cloudflare Workers host.

## Install

```toml
bsv-middleware-core = "0.6.0"
```

The SDK requirement is bsv-rs 0.12.3 (caret: 0.12.3 or a later 0.12 patch), and Rust 1.89; core 0.4.0 provides a source API and an optional work limit.
Every door reads at most `DEFAULT_PAYMENT_BYTES_LIMIT` (614,400, 600 KiB) bytes of a payment, measured on the decoded transaction (below).
A script declined under a work bound the host names is the host's `Unverifiable` with
`WorkNotJudged`, naming the input and the cause: not judged (422 `ERR_PAYMENT_WORK` in the adapter).
The crates set no work bound themselves. The run of each script is allowed `DEFAULT_STACK_MEMORY_LIMIT` bytes of memory:
16,000,000 on wasm32, 32,000,000 on a 64-bit target. The default is a million instructions' worth, in the unit the
library counts an instruction in on that target; a host that needs a figure that does not move with the library names
its own (`memory_limit`), with `verify_brc29_payment_stream_with_memory_limit`.

- A larger payment goes with a named memory figure: the figure covers a script's instructions and the copies a signature
  check makes of it, so a host that raises `payment_bytes_limit` names `memory_limit` in the same call.
- A figure named on an earlier line covers more on this one (it bounded each stack; it is now one budget for both
  stacks, a step's working memory, both scripts' instructions and those copies): measure your own payments again before you
  keep a figure or raise a size.
- What one run holds on a 64-bit host. The published key library states a bound for 64-bit targets (its changelog,
  `[0.12.3]`): judging a spend holds at most `3 * B + 2 * S + 17 * T + 160 KiB` of heap, where `B` is the memory budget,
  `S` the bytes of script, `T` the bytes of the transactions handed in, and 160 KiB is 163,840 bytes. At a 64-bit host's
  default and the largest payment read by default (614,400 bytes, counted whole as `S` and as `T`) that is 107,837,440
  bytes for one run. In that formula a byte more of `memory_limit` adds 3 bytes, a byte more of `payment_bytes_limit`
  19.
- What is held in a Worker (wasm32). The published library states its bound for 64-bit targets and none for wasm32. What
  this repository's checks hold in a Worker is the budget: the default there is 16,000,000 bytes, and at the largest
  payment a run the library counts at that figure is judged and one it counts a byte over is declined. They hold no
  figure for what a run allocates there. The 64-bit formula worked with a Worker's default gives 59,837,440 bytes: a
  guide for a host's own measure, not a bound.
- What is left is for everything else. Beside a run, a host holds the payment as the door itself reads it, every other
  payment held at that moment and its own state: measure your own payments, on your own target, before you raise either
  figure or admit many at once.

A script this host declines memory for under that budget is **not judged**: the
budget is the host's memory bound, not a rule of the chain, and the answer is no
verdict on the payment. It is `Unverifiable` with
`UnverifiableReason::MemoryNotJudged { offset, txid, input, resource, budget,
attempted }`: the unproven transaction whose script was running, which is the
payment itself or one of its ancestors (bsv-rs runs the scripts of a transaction
only when it carries no merkle path of its own), and its input (from the payer's own
bytes), the resource (`Stack`, `AltStack`, `ElementSize`) and the budget in force at the door;
`PaymentVerdict::is_memory_decline()` names it. Its text (`reason.to_string()`) is
the description to give the payer, with the way out (here at a 64-bit target's default;
on wasm32 the default's figure is 16000000):

> Not judged: this host declined memory for the script of input 1 of transaction
> \<txid\>, an unproven transaction in this payment's BEEF (the payment itself or one
> of its ancestors). This host's memory bound is 32000000 bytes for one script's run: a
> bound of this host, not a rule of the chain, and no verdict on the payment. Present this
> payment again once transaction \<txid\> has its proof; do not pay a second time for it.

The adapter answers it 422 `ERR_PAYMENT_MEMORY`. The reference verifier runs under no
such ceiling and names no budget here. A host on the core answers and counts these
declines from the typed reason, with the adapter's own body and log line:

```rust,ignore
if let PaymentVerdict::Unverifiable { reason } = &verdict {
    if let UnverifiableReason::MemoryNotJudged { txid, input, resource, budget, .. } = reason {
        let at = input.map_or_else(|| "none".to_string(), |i| i.to_string());
        log::warn!("payment.not_judged code=ERR_PAYMENT_MEMORY resource={resource} txid={txid} input={at} payer={sender_identity_key}");
        // 422, before any catch-all arm; the description is the sentence above.
        let body = serde_json::json!({
            "status": "error",
            "code": "ERR_PAYMENT_MEMORY",
            "description": reason.to_string(),
            "resource": resource,
            "budget": budget,
            "txid": txid,
            "input": input,
        });
        return respond(422, body);
    }
}
```

### A payment longer than this host reads: not judged

Every verifying door reads at most `DEFAULT_PAYMENT_BYTES_LIMIT` (614,400, 600 KiB) bytes of a
payment, measured on the decoded transaction: the BEEF or transaction as bytes, never the length of an encoding
(base64, JSON, a header's value or a multipart part) that carried them. It refuses a longer one before it parses or
verifies any of it. A Worker's isolate is memory-limited, and a door bounds what it reads.
A door that takes a slice compares its length
before any reader is built; `verify_brc29_payment_stream` counts the bytes as it pulls
them from the source and pulls no further once it holds one byte past the figure, so no
reader and no tap sees a byte past it. A host that needs another figure names it with
`verify_brc29_payment_stream_with_limits` (`verify_brc29_payment_stream_with_memory_limit`
with a last `payment_bytes_limit: Option<usize>`; `None` means the default), and names
`memory_limit` with a larger one.

The reference's payment middleware (bsv-blockchain/ts-stack 57c5f13, `packages/middleware/payment-express-middleware`) names a figure for a payment carried in the body, 4 MiB of payment JSON by default (`src/index.ts:368`), refuses a larger part with 413 and the code `ERR_MALFORMED_PAYMENT`, and leaves a header-carried payment's size to the HTTP server. The status here matches the reference's (413). The code differs on purpose: `ERR_PAYMENT_SIZE`, because the payment is not judged, so it is not malformed. The default here is lower than the reference's. An ordinary payment is about a kilobyte (in 727 real payments the median was 1.2 KB and the largest 434 KB), and a host that must read a larger payment names its figure. The figure is provisional: it is read again at each bsv-rs pin of this crate and raised to the door's natural figure when a pin allows it.

The answer is `Unverifiable` with `UnverifiableReason::SizeNotJudged { size, budget }`
(`size` where the door knows it: a slice's length; `None` at a source door);
`PaymentVerdict::is_size_decline()` names it, and its text is the description, one
sentence:

> Not judged: this payment is 614401 bytes, and this host reads at most 614400 bytes of
> a payment: a bound of this host, not a rule of the chain, and no verdict on the payment.
> Present this payment again after the next block: if its size is unconfirmed ancestry, it
> will be smaller. Do not pay a second time for it.

(With the size not known: "this payment is more than 614400 bytes, the most this host
reads of a payment", the rest the same.) The adapter answers it 413 `ERR_PAYMENT_SIZE`.
A host on the core answers and counts it beside the memory arm, before any catch-all:

```rust,ignore
if let PaymentVerdict::Unverifiable { reason } = &verdict {
    if let UnverifiableReason::SizeNotJudged { size, budget } = reason {
        let at = size.map_or_else(|| "none".to_string(), |s| s.to_string());
        log::warn!("payment.not_judged code=ERR_PAYMENT_SIZE resource=Size size={at} budget={budget} payer={sender_identity_key}");
        let mut body = serde_json::json!({
            "status": "error",
            "code": "ERR_PAYMENT_SIZE",
            "description": reason.to_string(),
            "budget": budget,
        });
        if let Some(size) = size {
            body["size"] = serde_json::json!(size);
        }
        return respond(413, body);
    }
}
```

The SDK's `MerklePath` refuses a lone hashed leaf at a nonzero offset; the
payment refusal is payer-side and names the offset.
LOW's tower, the relay's door, Zanaadu's door and wallet-infra should follow
[the re-pin migration](CHANGELOG.md).

### A request's body: the auth layer's bounds

`body_bound` holds the rules a host's auth layer applies to a request's body before it authenticates the caller. The
figures are the host's, held in one `BodyBounds` value (`Default` is the three defaults; `BodyBounds::new`,
`with_max_request_body_bytes`, `with_max_held_body_bytes`, `with_body_deadline`):

- `DEFAULT_MAX_REQUEST_BODY_BYTES`, 8,388,608 (8 MiB, the reference auth middleware's figure): the most of one
  request's body the layer reads.
- `DEFAULT_MAX_HELD_BODY_BYTES`, 33,554,432 (32 MiB, four bodies at the bound): the most the layer holds at once in
  one isolate, each body charged as it arrives. The total bounds the bodies this layer is holding while their callers
  are not yet authenticated; it does not bound the bodies that authenticated requests' handlers are still holding,
  because a body is given back to the count when it is handed to the host, and a host bounds those by its own work.
  The total is one figure for the isolate and does not tell a known caller from an unknown one: the layer holds no
  session in the isolate, and telling them apart would cost a storage round trip before every read.
- `DEFAULT_BODY_DEADLINE`, 30 seconds (the reference auth middleware's figure): the longest the whole read of one body
  runs.

`BoundedBody::admit(&ledger, declared, budget, total)` comes first, before any byte is read: a declared length
(`declared_length(content_length)`, decimal digits only) over `budget` is `BodyRefusal::TooLarge { size: Some(..) }`.
Admission charges nothing to the isolate's `BodyLedger` and reserves nothing. `push(chunk)` then charges the chunk to
the `BodyLedger` under `total` before it keeps it (a chunk that would pass the total is not kept:
`BodyRefusal::BodiesFull`), keeps at most `budget` + 1 bytes in a buffer that grows with what has arrived, and is
`TooLarge { size: None }` once it holds one byte past `budget`; after either refusal the host pulls no further chunk.
`into_vec()` hands the bytes over and gives the charge back; dropping the value gives it back on every other path. The
host times the read against `body_deadline` and answers a body that has not ended in time with
`BodyRefusal::TimedOut { held, waited_ms, deadline_ms }`.

`BodyRefusal::status()` is 413 (`ERR_AUTH_BODY_TOO_LARGE`), 503 (`ERR_AUTH_BODIES_FULL`, with
`retry_after_seconds()`, 2) or 408 (`ERR_AUTH_BODY_TIMEOUT`); `to_json()` is the answer's body (`status`,
`code`, `description`, and for a 413 `budget` and `size` where a length was declared); `log_line()` is the one
`auth.body_refused` line. The descriptions:

- "This request's body is {size} bytes, and this host reads at most {budget} bytes of a request: a bound of this host."
- "This request's body is more than {budget} bytes, the most this host reads of a request: a bound of this host."
- "This host is holding as many request bodies as it reads at once; send the request again shortly: a bound of this
  host, not a fault of the request."
- "This request's body did not arrive within {seconds} seconds, the longest this host waits for one: a bound of this
  host."

The Workers adapter applies them at its three reads (a general message, the handshake, the session lane). The
defaults apply by themselves; to name its own figures a host calls the `_with_body_bounds` twin of its entry point:

```rust,ignore
let bounds = BodyBounds::default()
    .with_max_request_body_bytes(12 * 1024 * 1024)
    .with_max_held_body_bytes(48 * 1024 * 1024)
    .with_body_deadline(std::time::Duration::from_secs(20));
let auth = process_auth_with_body_bounds(req, &env, &auth_options, bounds).await?;
```

The reference auth middleware (bsv-blockchain/ts-stack 57c5f13) names 8 MiB for one request (`src/index.ts:52`), a
64 MiB total that each chunk is counted against as it arrives, answered 503 (`src/rawRequestBody.ts:19`, `:88-90`),
and a 30-second read answered 408 (`src/index.ts:2213`, `src/rawRequestBody.ts:101`). The bound on one request, the
deadline and the counting as a body arrives match the reference's. The total differs in figure, because a Worker's
isolate is memory-limited and serves several requests at once, and matches in the 503. The adapter's README lists
the other differences.

## Sources, multipart payments and work budgets

Core callers add `work_limit: None` to `verify_brc29_payment` and
`verify_brc29_payment_verified`. `verify_brc29_payment_stream` takes an
`AsyncByteSource`; `SliceSource` is the bounded-chunk slice wrapper.
Implement `HeaderService::mining_tip` for finality and the maturity of a coin of a coinbase or a
confiscation transaction.
Missing context is a server-side `MiningContextUnavailable`, never a guessed verdict.

The adapter keeps its existing verify signatures with no budget. Read
`payment_work_limit(&env)?` once and pass it to `verify_brc29_payment_budgeted`
or `verify_brc29_payment_source`. `PAYMENT_WORK_LIMIT` is optional: absent or
blank means no bound, a positive decimal u64 bounds each unproven input,
and `0` or a non-number is `BadWorkLimit`, 500 `ERR_SERVER_MISCONFIGURED`.
A bound of `1000000` units per input is a working figure; a one-input P2PKH witness needs 694.
A host measures its own payments on this line before it sets a tighter one.
A resource decline is payer-side, 400 `ERR_PAYMENT_INVALID`, with the quote kept.
The bound is per input, not per request. The Worker's configured CPU cap bounds
total request work (Paid defaults to 30 seconds); this release adds no request clock.

After authentication, use `split_multipart_payment(&req, body)` and feed
`payment.transaction()` to the source verifier with `payment.prefix()` and
`payment.suffix()`. The original multipart body moves into `PaymentPart`;
only the handler payload is copied out, and base64 decodes in 3 KB chunks.
The x402 helper switches above **8,192 bytes of payment JSON**, when multipart
is advertised. It sends an `x-bsv-payment` JSON part and an optional binary
`body` part. This is the helper's threshold, replacing the design's approximate
16 KB. `prepare_multipart_payment` is removed in adapter 0.8.0: call `split_multipart_payment`.
BRC-104 authenticates the entire body before payment verification; its digest
path holds one body copy. Signed refusal payloads keep their existing shape.

`UrlHeaderService` uses `/findChainTipHeaderHex`, `/getChain`, and up to ten
`/findHeaderHexForBlockHash?hash=...` lookups to compute the tip's median time
past from its ancestry. Mainnet and testnet activation heights follow the SV
node's chain parameters. No candidate block time is guessed before CSV:
pre-CSV time locks decline without explicit context from a custom service.

The door reads at most `DEFAULT_PAYMENT_BYTES_LIMIT` bytes of a payment. The release witness
`core/tests/stream_memory.rs` (ignored by default) runs the SDK's streaming reader alone over BEEF bodies of 16, 64 and
128 MB, and expects the door to answer each of them `SizeNotJudged` at the default.

## What it decides

**A payment check answers in six words, never a boolean:**

```rust
pub enum PaymentVerdict {
    Verified { satoshis: u64 },
    Underpaid { paid: u64, required: u64 },
    WrongScript { expected: String, actual: String },
    NoHeaderService,
    RootMismatch { height: u32, root: String },
    Unverifiable { reason: UnverifiableReason },
}
```

**The payment's bytes.** A payment of at most `DEFAULT_PAYMENT_BYTES_LIMIT` bytes is read through the streaming
reader of bsv-rs (`transaction::verify_stream`) twice, for its structure alone and then with its scripts run, one
element in hand (and since 0.5.2 read whole once more by the library's in-memory reader, under the proportional parse
budget the output check uses, at most `PAYMENT_PARSE_OVERHEAD_MULTIPLE` times its bytes, for its proofs' roots, every
one asked of the header service before any script runs, and the settlement of each unproven coin's era), the scripts run
under the node's standard word of the spend's era (since 0.5.2: the chain's parameters from
`HeaderService::chain_params`, mainnet unless the host says otherwise, the tip and each proven coin's height; an
unproven coin's era settled by the stack's interval rule, `coin_era`, an era not settled being `NotJudged`: ask the
wallet's door); a
refusal of the bytes names the offset and the reader's kind. A longer one is `SizeNotJudged` (above). No count bound
lives here; the caller may bound work per input.

**A payment is Atomic BEEF (BRC-95).** Its prefix names the transaction that pays. A BEEF with no prefix (V1 or V2
written alone) is the payer's to send again: `Unverifiable` with `NotAtomic`, whose text says what to send (the same
payment as Atomic BEEF, the form a BRC-100 wallet's `createAction` returns), before any of the bundle is read or a
header is asked. The check never rewrites a payer's bytes. The same holds at `verify_payment_output`,
`payment_subject_txid` and the structural opt-out.

`verify_brc29_payment` runs, in order:

1. the service gate: `None` is `NoHeaderService`, fail closed, before the bytes are read;
2. the bytes' own words, no header asked and no script run: the size, the Atomic prefix (`NotAtomic`), the structure
   (`InvalidBeef { offset, kind, .. }` at the soonest fault in stream order), the named transaction's output
   (`OutputMissing`, `WrongScript`, then `Underpaid`), a proof's presence (`NoProof { txid }`, the transaction whose
   proof is absent) and the parse budget (`NotJudged`, `memoryBudget`);
3. every root: each distinct root of the bundle's proofs, lowest height first, held to the header service's answers,
   each height asked once: in calls of at most 1,000 heights where the service has one (`HeaderService::merkle_roots`),
   by `merkle_root` a height at a time where it has not, and nothing more after the first `Err`. A root
   that differs from its header is `RootMismatch`; one the service could not answer is `Unverifiable` with
   `HeaderLookupFailed { height, .. }`, a refusal (fail closed, by the rule adopted 2026-10-08: an unchecked root is
   not evidence);
4. the tip, only where it can move the spend's era or where a lock time or a coin's depth needs it;
5. the scripts, under the node's standard word: a spend judged and refused is `SpendRefused { txid, input, .. }`; one
   not judged (this host's memory or work bound, a coin's era not settled, a parent the payment gives by its id
   alone) is `MemoryNotJudged`, `WorkNotJudged` or `NotJudged`, never a refusal; all taken is `Verified`. A refused
   transaction that the payment's own proofs show is mined, itself or by one that rests on it, is `NotJudged` (`other`);
   one that pays a script hash is refused where every height it can have is at or past Genesis, else `NotJudged`
   (`beforeGenesis`). Both name the transaction and no input: present the same payment again with that transaction's own
   proof. The text of the first (`other`) says: "where this transaction's own proof is not in the payment, present the
   same payment again with it; a payment that spends a coin twice is not taken with any proof".
   A payment whose transactions spend one coin twice is not taken, and no proof cures it: it is answered by the
   first fault met, `SpendRefused` or `NotJudged` (`other`) of the transaction that spends the coin again, or the word of
   a fault met before it.

`verify_brc29_payment_verified` answers the same with the subject's txid (`VerifiedPayment { satoshis, txid }`).

`UnverifiableReason` splits the class: `is_server_side()` is true for
`HeaderLookupFailed` and `MiningContextUnavailable` (the host's 5xx with the quote kept; the same payment retried later) and false for every
other reason (the host's 4xx). Of those, only a spend refused (`node_answer()`'s `ERR_SPEND_REFUSED`) of the payment
itself or of a transaction it rests on ends the payment; under every other the payer presents the same payment again.
`PaymentFault` (an `Err`) is the host's own fault alone: the server's key does not derive, or the expected script a
host passed the script door is not one (`ExpectedScript`). A payer's bytes never produce an `Err`.

Only `Verified` serves (`is_verified`; every other word `is_refused`). `verify_brc29_payment_structural_only` is
the named opt-out: the reader's structure with no script run, the output, the proof's presence, and the roots NOT
asked; a payment that passes is `Unverifiable` with `RootsUnchecked { satoshis, roots }` so the skip is visible; a
host that serves on that answer does so because its caller named the opt-out, never through the full check.

**The header service is a trait.** No URL lives in the core.

```rust
pub trait HeaderService {
    fn merkle_root(&self, height: u32)
        -> impl Future<Output = Result<Option<MerkleRoot>, ServiceError>>;
}
```

`Ok(Some(root))` is the header at that height, `Ok(None)` means not indexed yet, `Err` means the service could not
answer. A host implements it over whatever it has: an HTTP header service, a service binding, a cached header store,
a fixture (`LookupFn` wraps a closure).

**The stores are traits.** `PaymentPrefixStore` binds a derivation prefix to its first subject txid
permanently (M14, BRC-105). `claim_prefix` returns `PrefixClaim::{Won, Retaken, SameTransaction,
OtherTransaction, Unknown}`. Only `Won` and `Retaken` proceed to the wallet. A released record can be
re-taken only by its own txid; held and served records refuse even that txid. Every release
retains the binding forever. Since 0.5.1 a release frees only the attempt that took the claim:
`take_prefix` hands back a `PrefixHold` (prefix, txid, `AttemptToken`) for `Won` or `Retaken`, and
`release_hold(hold)` consumes it, answering `HoldRelease::Freed`, or `Unchanged` when the hold is not
that attempt's any more (released already, re-taken by another attempt). Both are provided methods:
a store that implements only `claim_prefix` and `release_prefix` (now deprecated) still compiles, its
holds carry no token and its release answers `Unbound`, and the conformance kit's
`LAW_PREFIX_ATTEMPT` fails it. `Retaken` is a re-take of a released attempt answered by a store whose
re-take is exact, used by every door that shares the wallet identity: on it alone a door serves a
wallet answer of `accepted: true, isMerge: true`. Any other store answers a re-take `Won`. The adapter
provides `D1PrefixStore` (D1, answers `Retaken`) and `KvPrefixStore` (KV, answers `Won`).
`D1PrefixStore` and `MemoryStore` bind a release to its attempt; `KvPrefixStore` keeps the provided
methods (its holds carry no token, its release frees by prefix and transaction and answers `Unbound`):
a host that needs the binding keeps its payment prefixes in `D1PrefixStore`. The adapter's repository
does not run this kit on `KvPrefixStore`.

**What a backend must offer.** A claim is one indivisible step against the backend: a
compare-and-set, an upsert under a unique key read back in the same transaction, or a
single-threaded actor that owns the key. No other claim of the key may come between the read that
decides a claim and the write that records it. With the feature `conformance`,
`store::conformance` is the kit that runs an implementation against its trait's laws: N claims of
one key, and N re-takes of a key claimed once and released, started together at every N from 2 to
33 by default (one winner); a release started together with N claims of its key (at most one
winner, and the record left as the winner count says); N releases started together, then N claims
(one winner); each N driven under every schedule of `conformance::schedules` (reversed, lockstep,
each claim held ahead in turn, and seeded random orders whose seed a violation names); the
sequential laws; a legacy record; and a fault that is `Err`. The kit's docs list every pair of a
trait's operations and the law that runs that pair together, or why there is none. It catches a
store whose claim or release can be interrupted between its read and its write when the claims
or releases one law starts together, under one of those poll orders at one of those N, break it
in that window; it runs no law with two releases and a claim at once, nor a release of a key no
claim holds; it does not order a backend's own I/O, and it runs on one thread. By default a
claim is held back for at most 64 passes (`HELD_PASSES`); a host raises the bounds with
`.sizes(..)`, `.held_passes(..)` and `.random(..)`. An `Err` under contention is a violation,
so a raised bound can also fail a store that never lets two claims win but answers `Err` after
waiting. The kit can show that a store races; it cannot show that a store never does. A host enables it in its development dependencies
and runs it in its own tests:

```rust,ignore
// [dev-dependencies] bsv-middleware-core = { version = "0.6.0", features = ["conformance"] }
let fail = |on: bool| store.fail(on); // the store's fault switch, if it has one
conformance::prefix_store(&store, "run-1").fault(&fail).run().await.unwrap();
```

`PaymentNonceStore` holds BRC-104 request nonces under their session; `ClaimStore` holds idempotency
keys, such as refund-once keys. Neither is for payment prefixes. All fail closed by contract:
a storage fault is an error, never a fresh claim. `MemoryStore` implements all three for tests
and single-process hosts. `PAYMENT_NONCE_SCOPE` is deprecated and retained as a legacy KV namespace.

## What else is here

- `brc29`: BRC-29 derivation (`expected_locking_script`, the sender's side, the derivation-prefix HMAC nonce)
  and the pays-us-correctly check (`verify_payment_output`). `payment_subject_txid` uses the same
  subject selection, from one parse of the bytes: the transaction the Atomic BEEF names (a BEEF with no prefix is
  `NotAtomic` at both).
- `spv`: the per-root decision (`decide_root`, pinned by a table) and the loop over a proof's roots
  (`check_roots`: each height asked once; the first mismatch decides, the first call not answered ends the asking, the
  lowest unanswered height is the `HeaderLookupFailed` height).
- `brc104`: BRC-104 header names, the signed request and response payloads, the header pairs a message is sent as.
- `auth`: BRC-103 message build and verify over a `SessionBinding`: sign, verify against the SESSION's identity
  (the header is a claim), the handshake's `InitialResponse`, the signed general message that carries a response.
- `session_lane`: the MAC'd session lane (one handshake, then no wallet calls per request), pure.
- `refund` (feature `refund`): the refund key derivation and the `createAction` template signer.
- `types`: `AuthContext`, `PaymentContext`, `BsvPayment`.

## What is not here, by design

No HTTP request type, no fetch, no KV, no Durable Object, no SQL, no clock read, no logging. Every function takes
what it needs as data and answers with data; the host owns every side effect and every policy decision.

The one runtime-shaped thing in the dependency tree is the SDK's own: `bsv-rs`'s `auth` feature (the BRC-103
message types and the HMAC nonce) brings `tokio`'s sync and time primitives transitively. This crate uses none of
them, declares no executor, and its tests run on `tokio`'s current-thread runtime as a dev-dependency only.

## Conformance

`tests/conformance_brc29.rs` runs the implementation-neutral BRC-29 payment vectors
(`conformance/brc29-payment-vectors.json`, 22 cases, the stack review repository's owned file) through
`verify_brc29_payment` with a stub service, reading the file the way a second implementation does: from JSON only,
and checks the outcome as well as the word: only `Verified` serves; `spv-lookup-error` is refused as `Unverifiable`
with `fields.height` (the server's side); `spv-no-root` and `spv-incomplete-beef` are
refused as `Unverifiable` with no fields (the payer's side, the refusal naming the absent
transaction, nothing asked of the service). The copy under this crate's `conformance/` is shipped in the package so
the published crate runs the vectors on its own; the repository root's copy is pinned to the owner's bytes by
digest, and this copy byte-identical to it, by the Workers adapter's runner.

## Build

```bash
cargo test -p bsv-middleware-core --all-features
cargo clippy -p bsv-middleware-core --all-features --all-targets -- -D warnings
```

## License

MIT OR Apache-2.0.
