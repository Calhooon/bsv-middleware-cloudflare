# bsv-middleware-cloudflare

BSV authentication and payment middleware for Cloudflare Workers. Rust compiled to WASM.

Port of [`auth-express-middleware`](https://github.com/bitcoin-sv/auth-express-middleware) and [`payment-express-middleware`](https://github.com/bitcoin-sv/payment-express-middleware) for the Cloudflare Workers runtime. Implements BRC-103/104 mutual identity auth and BRC-29 direct payments, with session and payment state persisted in Cloudflare KV. Error codes, HTTP statuses, and header names match the Express versions.

## What it provides

- **`process_auth`** / **`process_auth_with_storage`** - BRC-103/104 mutual identity handshake, session verification, certificate exchange, and per-request replay protection (each `x-bsv-auth-nonce` is single-use per session). Returns the authenticated identity key, a reusable session handle, and the raw request body. Every authentication refusal is a 401 response from the middleware itself (0.4.1), with CORS, unsigned; an `Err` is a fault (storage, the server's key, the transport).
- **`process_payment_with_storage`** - BRC-29 payment verification. Emits `402 Payment Required` with derivation prefix, accepts `x-bsv-payment` header, reads output 0 of the payment and refuses it (`400 ERR_INVALID_PAYMENT`, the quote kept) unless it pays this server's BRC-29 derived key at least the price (0.3.8; 400 since 0.4.0), internalizes via a remote wallet storage endpoint, gates on the wallet's `accepted` flag, and enforces single-use derivation prefixes. `satoshis_paid` is the amount read from the output. The prefix binds its first txid permanently (M14). A host that keeps the header-only entry point (`process_payment_with_storage` or `process_payment_with_storage_signed`) on this release advertises the header alone on its 402 (that entry point reads no body): to keep offering multipart, call the `_and_body` entry point (`process_payment_with_storage_and_body` or `process_payment_with_storage_signed_and_body`).
- **`sign_json_response`** - signs outbound JSON responses so BRC-103/104 clients (e.g. `AuthFetch`) can verify server identity and message integrity. Equivalent to Express's `res.json` hijacking, but explicit.
- **`WorkerStorageClient`** - WASM-compatible RPC client for a wallet storage server (e.g. `storage.babbage.systems`), used by the payment middleware and optional refund flows. Its `*_typed` calls answer a `StorageCallError`: `Answered` (its `code`, `message` and `data` as sent) only for the storage server's verified answer to this call (HTTP 200, a JSON-RPC 2.0 response with this call's `id`, its BRC-104 signature verified under the session's server key and nonces), `NoAnswer` for everything else (the call may have been carried out). A host decides by the variant, never by an error's text: `NoAnswer`'s text may carry bytes of a reply that was not verified. `Answered` is the storage server's verified word for this call. A host ends a payment's record only on a credit; a refusal's code chooses what it tells its buyer, never the record's end. At the wallet storage server (`bsv-wallet-infra-cloudflare` v0.8.5), from `internalizeAction`: `ERR_SPEND_REFUSED`, nothing stored: the server's relay rules refuse the transaction `data.txid` names, as presented; where it is the payment or one the payment rests on, a new payment may be asked for, and the refused one's record is kept; where it is another transaction of the bundle, present the same payment again without it, never a new one. `ERR_NOT_FINAL`, `ERR_IMMATURE_COINBASE`, nothing stored: the same payment again, never a new one. `ERR_NOT_JUDGED`, nothing stored: no verdict, `data.cause` says why; never replaced by a new payment on this answer alone, the same payment again once its cause can change. A refused argument (`-32602`, no `data.code`), nothing stored: the same payment again once it is whole, or with the argument corrected, never a new one. `ERR_TX_REFUSED` and an internal error (`-32603`), the payment may be stored: handle it as `NoAnswer`, the same payment again, never a second one. A code not named here is handled as `NoAnswer` until its meaning at the server is read. The untyped calls are unchanged and verify nothing.
- **Optional `refund` feature** - BRC-41 refund transaction builder for partial-refund scenarios (e.g. AI agents that pre-charge and refund on failure). Not present in the Express reference.
- **`verify_brc29_payment`** / **`verify_brc29_payment_output`** (0.3.6) - checks, before anything is internalized, that a BRC-29 payment output pays *this* server's derived key at least the quoted amount inside a structurally complete BEEF, with merkle roots checked against a header service you run (required: no service, no verdict; `verify_brc29_payment_structural_only` is the named opt-out without SPV). For callers with their own payment flow; the stock middleware runs `verify_brc29_payment_output` itself (0.3.8).
- **Optional `d1-claims` feature** - `D1PrefixStore` is the exact payment prefix backend. `payment_prefix_gate_hold` / `release_payment_hold` support custom doors (a release frees only the attempt that took the claim); the separate nonce-named helpers are for idempotency keys only.

## Shape (0.4.0): the core and the adapter

Since 0.4.0 the rules live in a runtime-free crate, [`bsv-middleware-core`](core/README.md) (this repository,
`core/`), and this crate is the Cloudflare Workers adapter over it:

| the core (`bsv-middleware-core`, no runtime) | this crate (`bsv-middleware-cloudflare`, Workers) |
|---|---|
| BRC-103 message build and verify over a `SessionBinding` (sign, verify against the SESSION's identity, the handshake replies, response signing) | reading a `worker::Request` into those messages, the session records, the replay guard, the HTTP answers, CORS |
| BRC-29 derivation, the output check, the streaming reader's validity and spends (bsv-rs, the scripts run; since core 0.5.2 under the node's standard word of the spend's era, an unproven coin's era settled by the stack's interval rule, `NotJudged` meaning ask the wallet's door), the proof's presence and the SPV decision, answered in six words (`PaymentVerdict`: `Verified`, `Underpaid`, `WrongScript`, `NoHeaderService`, `RootMismatch`, `Unverifiable { reason }`) | `verify_brc29_payment` and friends with their 0.3 signatures, `PaymentVerifyError`, and `accept_verdict`, the one visible match from the words to it |
| the `HeaderService` trait (no URL type in the core; `None` fails closed) | `UrlHeaderService`: Workers `fetch` to a ChainTracks-compatible base URL behind the 0.3.6 configuration gate; `HostHeaderService`: the same requests through a service binding where the host declares one |
| the `PaymentNonceStore` and `ClaimStore` traits | KV, Durable Object and D1 implementations (`SessionNonceStore`, `D1ClaimStore`) |
| the session lane's rules, the refund key derivation and the template signer, the context types | the lane's door and store, `issue_refund` over the storage client |

**Every 0.3 public item keeps its name, path and signature** (re-exported from the core where the type moved);
adopters upgrade by bumping the version. The core is reachable as `bsv_middleware_cloudflare::core` for code that
wants the words or the traits directly.

## Why Cloudflare Workers

Workers are request-scoped and have no in-process memory, so a direct port of the Express middleware isn't possible. Adaptations:

- **Sessions in Cloudflare KV** (`KvSessionStorage`) - configurable TTL, keyed by session nonce plus an identity index for lookups.
- **Payments in Cloudflare KV** (`KvPaymentStorage`) - duplicate-txid detection, unspent tracking, derivation prefix lifecycle.
- **No `res.json` hijacking** - Workers can't intercept response construction. Call `sign_json_response(&body, status, &[], &session)` explicitly before returning.
- **Remote wallet instead of local wallet object** - Workers can't host a `WalletInterface`, so `WorkerStorageClient` speaks JSON-RPC to a storage server over HTTP, authenticated by BRC-103/104.
- **Async everywhere** - KV reads, HTTP calls, and auth verification are all `async`, matching the Workers runtime.

Error codes, HTTP statuses, and all `x-bsv-auth-*` / `x-bsv-payment-*` header names are identical to the Express versions. Clients that talk to Express middleware will talk to this middleware unchanged.

Where the payment door answers a situation otherwise than the reference's payment middleware, each place is a row of
[`docs/REFERENCE-DIFFERENCES.md`](docs/REFERENCE-DIFFERENCES.md).

## Install

```toml
bsv-middleware-cloudflare = "0.9.0"
# Runtime-free hosts:
bsv-middleware-core = "0.6.0"
```

Both crates require bsv-rs 0.12.3 or a later 0.12 patch (caret). The adapter needs Rust 1.91, the core Rust 1.89. Work
limits are optional, default `None`. The run of each script of a payment is allowed `DEFAULT_STACK_MEMORY_LIMIT` bytes
of memory: 16,000,000 in a Worker (wasm32), 32,000,000 on a 64-bit host. The default is a million instructions' worth,
in the unit the library counts an instruction in on that target; a host that needs a figure that does not move with the
library names its own (`memory_limit`), with `verify_brc29_payment_budgeted_with_memory_limit` or
`verify_brc29_payment_source_with_memory_limit`.

- **A larger payment goes with a named memory figure.** The figure covers a script's instructions and the copies a
  signature check makes of it, so it is used up by a script's length: a host that raises `payment_bytes_limit` names
  `memory_limit` in the same call.
- **A figure named on an earlier line covers more on this one.** It is one budget for both stacks, a step's working
  memory, both scripts' instructions and those copies, where it bounded each stack: measure your own payments again before
  you keep a figure or raise a size.
- **What one run holds on a 64-bit host.** The published key library states a bound for 64-bit targets (its changelog,
  `[0.12.3]`): judging a spend holds at most `3 * B + 2 * S + 17 * T + 160 KiB` of heap, where `B` is the memory budget,
  `S` the bytes of script, `T` the bytes of the transactions handed in, and 160 KiB is 163,840 bytes. At a 64-bit host's
  default and the largest payment read by default (614,400 bytes, counted whole as `S` and as `T`) that is 107,837,440
  bytes for one run. In that formula a byte more of `memory_limit` adds 3 bytes, a byte more of `payment_bytes_limit`
  19.
- **What is held in a Worker (wasm32).** The published library states its bound for 64-bit targets and none for wasm32.
  What this repository's checks hold in a Worker is the budget: the default there is 16,000,000 bytes, and at the
  largest payment a run the library counts at that figure is judged and one it counts a byte over is declined. They hold
  no figure for what a run allocates there. The 64-bit formula worked with a Worker's default gives 59,837,440 bytes: a
  guide for a host's own measure, not a bound.
- **What is left is for everything else.** Beside a run, a host holds the payment as the door itself reads it, every
  other payment held at that moment and its own state: measure your own payments, on your own target, before you raise
  either figure or admit many at once.

A script this host declines memory for under the budget is **not judged**: the budget is this host's memory bound, not
a rule of the chain, and the answer is no verdict on the payment. The core's reason is `UnverifiableReason::MemoryNotJudged`
(the unproven transaction whose script was running, which is the payment itself or one of its ancestors, and its input,
from the payer's own bytes; the resource, `Stack`, `AltStack` or `ElementSize`; the budget in force at the door). bsv-rs runs the
scripts of a transaction only when it carries no merkle path of its own, so a transaction with its proof is never named.
`response_class()` answers it 422 `ERR_PAYMENT_MEMORY` (`PaymentVerifyError::is_memory_decline()`), with the JSON body of
`PaymentVerifyError::memory_decline_body()`:

```json
{"status":"error","code":"ERR_PAYMENT_MEMORY","description":"Not judged: this host declined memory for the script of input 1 of transaction <txid>, an unproven transaction in this payment's BEEF (the payment itself or one of its ancestors). This host's memory bound is 16000000 bytes for one script's run: a bound of this host, not a rule of the chain, and no verdict on the payment. Present this payment again once transaction <txid> has its proof; do not pay a second time for it.","resource":"Stack","budget":16000000,"txid":"<txid>","input":1}
```

The way out for the payer: present the same payment again once that transaction has its proof
(when it is the payment itself, once the payment is mined). It is never a 5xx and never served.
The adapter's doors return the decline as `PaymentVerifyError::Unverifiable`; `response_class()` gives
(422, `ERR_PAYMENT_MEMORY`) and `memory_decline_body()` the body, so a host that answers with those two answers 422 with
the body by itself. A host that maps `PaymentVerifyError` to a response with its own match answers this decline with
whatever its catch-all arm answers until it adds one arm on `is_memory_decline()` BEFORE that catch-all:

```rust,ignore
match &err {
    // ... the host's arms before its catch-all (a 503 for `is_server_side()`, ...) ...
    e if e.is_memory_decline() => (422, e.memory_decline_body().unwrap()),
    PaymentVerifyError::Unverifiable { .. } => /* the host's catch-all */,
    // ...
}
```

Each door logs one line per such decline, for a host
to count them: `payment.not_judged code=ERR_PAYMENT_MEMORY resource=<resource> txid=<txid> input=<input>
payer=<the sender's public identity key>`. The reference verifier runs under no such ceiling and names no budget here.
A decline under a work limit is not judged as well: `WorkNotJudged`, naming the transaction and the input,
422 `ERR_PAYMENT_WORK` in the adapter. A lone hashed leaf at a nonzero offset is refused by the
SDK's `MerklePath`, with a payer-side refusal naming the offset. See [the migration](CHANGELOG.md).

### A payment longer than this host reads: 413, not judged

Every verifying door reads at most `DEFAULT_PAYMENT_BYTES_LIMIT` bytes of a payment (614,400, 600 KiB) and refuses a longer one **before** it parses or verifies any of
it, before anything is claimed or handed to a wallet. A Worker's isolate is memory-limited, and a door bounds what it
reads. The figure is measured on the decoded transaction: the bytes of the BEEF or transaction that the payment's
`transaction` member decodes to, never the length of the `x-bsv-payment` header's value or of the multipart part as
presented (its base64 and the JSON around it). A door that takes a slice compares the slice's length before any reader
is built. A door that takes a source counts the bytes as it pulls them and pulls no further once it holds one byte
past the figure; no reader sees a byte past it. The multipart transport's source (`PaymentPart::transaction()`) is the
payment part alone: it is counted, and the request's other parts keep whatever the host allows. `split_multipart_payment`
checks the base64 of the whole payment part, so a malformed encoding is the payer's 400 `ERR_MALFORMED_PAYMENT` at any
figure a host names. The header door
(`process_payment_with_storage`) computes the decoded transaction's length from its base64's length, before decoding it.
The figure bounds the payment alone: the request's other parts keep whatever the host allows.

The reference's payment middleware (bsv-blockchain/ts-stack 57c5f13, `packages/middleware/payment-express-middleware`) names a figure for a payment carried in the body, 4 MiB of payment JSON by default (`src/index.ts:368`), refuses a larger part with 413 and the code `ERR_MALFORMED_PAYMENT`, and leaves a header-carried payment's size to the HTTP server. The status here matches the reference's (413). The code differs on purpose: `ERR_PAYMENT_SIZE`, because the payment is not judged, so it is not malformed. The default here is lower than the reference's. An ordinary payment is about a kilobyte (in 727 real payments the median was 1.2 KB and the largest 434 KB), and a host that must read a larger payment names its figure. The figure is provisional: it is read again at each bsv-rs pin of this crate and raised to the door's natural figure when a pin allows it.

The stock payment door (`process_payment_with_storage` and its twins) takes a payment only as Atomic BEEF (BRC-95), as
the reference's door does (`parseAtomicPayment`, bsv-blockchain/ts-stack 57c5f13,
`packages/middleware/payment-express-middleware/src/index.ts:105-126`): a payment with no Atomic prefix is 400
`ERR_INVALID_PAYMENT` ("The payment transaction is not an Atomic BEEF: send the payment as Atomic BEEF (BRC-95), the
form a BRC-100 wallet's createAction returns."), before the prefix is claimed or the wallet called. The door hands the
wallet the transaction the prefix names and its own dependency closure alone, as bsv-rs's `Beef::to_binary_atomic`
writes it, not what else the bundle carried.

The verifier a host calls itself (`verify_brc29_payment` and its stream and source forms, `verify_brc29_payment_output`,
the core's `verify_payment_output` and `payment_subject_txid`) holds a payment to the same form since 0.8.3: a V1 or V2
BEEF with no Atomic prefix is the core's `UnverifiableReason::NotAtomic`, 400 `ERR_PAYMENT_INVALID` in
`response_class()`, before any of the bundle is read or a header is asked, the quote kept; its description is the
reason's text: "the payment is a BEEF that does not name its transaction: send the same payment as Atomic BEEF (BRC-95),
the form a BRC-100 wallet's createAction returns". The check never rewrites a payer's bytes. A payment is judged by the
transaction its prefix names.

The core's reason is `UnverifiableReason::SizeNotJudged { size, budget }` (`size` where the door knows it: a slice's
length; absent at a source door). `response_class()` answers it 413 `ERR_PAYMENT_SIZE`
(`PaymentVerifyError::is_size_decline()`), with the JSON body of `PaymentVerifyError::size_decline_body()`:

```json
{"status":"error","code":"ERR_PAYMENT_SIZE","description":"Not judged: this payment is 614401 bytes, and this host reads at most 614400 bytes of a payment: a bound of this host, not a rule of the chain, and no verdict on the payment. Present this payment again after the next block: if its size is unconfirmed ancestry, it will be smaller. Do not pay a second time for it.","budget":614400,"size":614401}
```

Where the size is not known the body has no `size` and the description reads "Not judged: this payment is more than
614400 bytes, the most this host reads of a payment: ...", the rest the same. It is never a 5xx and never served. The
adapter's own doors and `response_class()` answer it by themselves. A host that maps `PaymentVerifyError` to a response
with its own match adds one arm on `is_size_decline()` BEFORE its catch-all, beside the memory arm:

```rust,ignore
match &err {
    // ... the host's arms before its catch-all (a 503 for `is_server_side()`, ...) ...
    e if e.is_memory_decline() => (422, e.memory_decline_body().unwrap()),
    e if e.is_size_decline() => (413, e.size_decline_body().unwrap()),
    PaymentVerifyError::Unverifiable { .. } => /* the host's catch-all */,
    // ...
}
```

Each door logs one line per such decline, for a host to count them: `payment.not_judged code=ERR_PAYMENT_SIZE
resource=Size size=<bytes or none> budget=<bytes> payer=<the sender's public identity key>`. A host that needs another
figure names it with `verify_brc29_payment_budgeted_with_limits` (a slice) or `verify_brc29_payment_source_with_limits`
(a source), each the `_with_memory_limit` function with a last `payment_bytes_limit: Option<usize>`; `None` means the
default. A host that names a larger size names `memory_limit` with it ([Install](#install)).

### A request body larger than this host reads: 413; 503 while it holds as many as it reads at once; 408 when it does not arrive in time

The auth layer reads a request's body before it authenticates the caller (the BRC-104 signature covers the body), at
three places: a general message (`process_auth*`), the handshake (`/.well-known/auth`) and the session lane
(`process_auth_lane*`). At each it runs one bounded reader, in this order, before any session is looked up or written
and before any signature is verified:

1. **The declared length.** A `Content-Length` over `max_request_body_bytes` is refused with nothing read. This is the
   only use of the declared length: it charges nothing to the total and reserves nothing.
2. **The read, charged as it arrives.** The body is read from the request's stream as it arrives. Each chunk is
   charged to the isolate's count (below) before it is kept, into one buffer that grows with what has arrived and
   never has room for more than `max_request_body_bytes` + 1 bytes. Once the buffer holds one byte past the figure no
   further chunk is pulled and the body is refused (413). A chunk that would take the count past
   `max_held_body_bytes` ends the read (503), and everything the body had charged is given back. That buffer is the
   `body` handed to the host.
3. **The deadline.** The whole read, not each chunk, has `body_deadline` to complete. A body that has not arrived in
   full by then is not read further (408), and everything it had charged is given back.

The figures are this host's, held in one `BodyBounds` value. The defaults apply by themselves; to name its own
figures a host calls the `_with_body_bounds` twin of the entry point it already calls:

```rust,ignore
// The defaults (8 MiB, 32 MiB and 30 seconds) apply by themselves:
let auth = process_auth(req, &env, &auth_options).await?;

// A host's own figures: the same call through its `_with_body_bounds` twin.
let bounds = BodyBounds::default()
    .with_max_request_body_bytes(12 * 1024 * 1024) // the most of one request's body
    .with_max_held_body_bytes(48 * 1024 * 1024) // the most held at once in this isolate
    .with_body_deadline(std::time::Duration::from_secs(20)); // the longest a body's read runs
let auth = process_auth_with_body_bounds(req, &env, &auth_options, bounds).await?;
```

Each entry point has a twin that takes the same arguments and a last `bounds: BodyBounds`:
`process_auth_with_body_bounds`, `process_auth_do_with_body_bounds`, `process_auth_with_storage_with_body_bounds`,
`process_auth_lane_with_body_bounds` and `process_auth_lane_with_storage_with_body_bounds`. The entry points without
the suffix apply `BodyBounds::default()`.

| Figure | Default | Why |
|---|---|---|
| `max_request_body_bytes` | `DEFAULT_MAX_REQUEST_BODY_BYTES`, 8,388,608 (8 MiB) | the reference's figure |
| `max_held_body_bytes` | `DEFAULT_MAX_HELD_BODY_BYTES`, 33,554,432 (32 MiB): four bodies at the default bound | one total for the isolate, smaller than the reference's (below) |
| `body_deadline` | `DEFAULT_BODY_DEADLINE`, 30 seconds | the reference's figure |

The layer keeps one count per isolate of the request-body bytes it holds at this moment, every request it is reading
counted together. A host names a total at least its bound on one request, or a body at the bound is never read. A
body is counted from its first byte until the layer hands it to the host (the `body` of `AuthResult::Authenticated` or
`LaneAuthResult::Laned`, from then on the host's) or drops it, on every path: an answer, a refusal, a fault, a request
that goes away while it is read. The total bounds the bodies this layer is holding while their callers are not yet
authenticated; it does not bound the bodies that authenticated requests' handlers are still holding, because a body
is given back to the count when it is handed to the host, and a host bounds those by its own work. The total is one
figure for the isolate and does not tell a known caller from an unknown one: the layer holds no session in the isolate
(sessions live in the host's store), and telling them apart would cost a storage round trip before every read. The
deadline runs on the Worker's timer (`worker::Delay`, `setTimeout`).

The answers are the layer's own, unsigned (no caller is authenticated yet), with the CORS headers:

| Refusal | Status | Code |
|---|---|---|
| a declared length over `max_request_body_bytes` (nothing read) | 413 | `ERR_AUTH_BODY_TOO_LARGE` |
| a body that reaches one byte past `max_request_body_bytes` as it is read | 413 | `ERR_AUTH_BODY_TOO_LARGE` |
| a chunk that would take the isolate's count past `max_held_body_bytes` | 503, `Retry-After: 2` | `ERR_AUTH_BODIES_FULL` |
| a body that has not arrived in full within `body_deadline` | 408 | `ERR_AUTH_BODY_TIMEOUT` |

```json
{"status":"error","code":"ERR_AUTH_BODY_TOO_LARGE","description":"This request's body is 8388609 bytes, and this host reads at most 8388608 bytes of a request: a bound of this host.","budget":8388608,"size":8388609}
{"status":"error","code":"ERR_AUTH_BODY_TOO_LARGE","description":"This request's body is more than 8388608 bytes, the most this host reads of a request: a bound of this host.","budget":8388608}
{"status":"error","code":"ERR_AUTH_BODIES_FULL","description":"This host is holding as many request bodies as it reads at once; send the request again shortly: a bound of this host, not a fault of the request."}
{"status":"error","code":"ERR_AUTH_BODY_TIMEOUT","description":"This request's body did not arrive within 30 seconds, the longest this host waits for one: a bound of this host."}
```

Each refusal logs one line, for a host to count them: `auth.body_refused code=ERR_AUTH_BODY_TOO_LARGE size=<bytes or
none> budget=<bytes>`, `auth.body_refused code=ERR_AUTH_BODIES_FULL held=<bytes> total=<bytes>` (the isolate's count
when the chunk was refused) or `auth.body_refused code=ERR_AUTH_BODY_TIMEOUT held=<bytes> waited=<ms>` (the bytes of
that body that had arrived). A `Content-Length` that is not decimal digits is read as no declared length. A request
with no auth headers is not read by the layer (it answers 401, or passes the request through under
`allow_unauthenticated`), so the bounds do not apply to it. `CloudflareTransport::extract_auth_message` and
`extract_auth_message_digest` read through the same reader at the defaults; a body refused there is
`Err(AuthCloudflareError::TransportError(..))` carrying the description. The core's `body_bound` module holds the
figures, the count (`BodyLedger`), the buffer (`BoundedBody`) and the refusal (`BodyRefusal`), re-exported at this
crate's root.

The reference's auth middleware (bsv-blockchain/ts-stack 57c5f13, `packages/middleware/auth-express-middleware`)
names 8 MiB for one request (`DEFAULT_MAX_REQUEST_BYTES`, `src/index.ts:52`) and, when it collects the raw body in the
layer, refuses a declared length over it before reading and stops at it while reading, both 413
(`src/rawRequestBody.ts:50-51`, `:87`); it counts each chunk as it arrives against a total across the bodies it is
collecting, 64 MiB (`rawRequestBody.ts:19`), answered 503 (`:88-90`); and it gives the read 30 seconds
(`index.ts:2213`), answered 408 (`rawRequestBody.ts:101`). The bound on one request, the deadline, the counting as a
body arrives and the three statuses match the reference's. The total differs in figure, because a Worker's isolate
is memory-limited and serves several requests at once. Other differences: the reference collects the raw body in the
layer only when the host sets `captureRawBody` (`index.ts:149`, `:2209-2220`), and this layer always does; the
reference answers one code, `ERR_AUTH_BODY`, with `Connection: close` and no `Retry-After` (`index.ts:2252-2258`),
and this layer answers three codes, with `budget` and `size` on a 413 and `Retry-After` on the 503; the reference gives
a body's count back when the response finishes or closes (`rawRequestBody.ts:55-64`), and this layer when it hands
the body to the host; the reference's total is not a setting (its constructor's default, `index.ts:2211-2215`), and
here it is; the reference also refuses a malformed `Content-Length` (400, `rawRequestBody.ts:41-49`), a non-identity
`Content-Encoding` (415, `:35-40`), a body that differs from its declared length (400, `:94`) and captures past a
count of pending ones (503, `:34`), and this layer adds none of those answers.

### A malformed authentication request: 400, before any storage call

The layer holds the shape of what a request names before it asks its session store anything:

| Refusal | Status | Code |
|---|---|---|
| `x-bsv-auth-nonce` or `x-bsv-auth-your-nonce` is not base64 of at most 64 bytes | 400 | `ERR_AUTH_MALFORMED` |
| a handshake's `initialNonce` or other nonce is not base64 of at most 64 bytes | 400 | `ERR_AUTH_MALFORMED` |
| a handshake's body over 1 MiB, a certificate response's among them (a host whose `max_request_body_bytes` is less answers the 413 above) | 400 | `ERR_AUTH_MALFORMED` |
| a request whose nonce would take its session past the Durable Object store's bound on one session's cell | 400 | `ERR_AUTH_MALFORMED` |

Its body is `{"status":"error","code":"ERR_AUTH_MALFORMED","description":"The authentication request is malformed: ..."}`,
unsigned, with the CORS headers; the code is the reference's. The figures are `NONCE_BYTES_LIMIT` and
`HANDSHAKE_BODY_BYTES_LIMIT`. The reference's client sends nonces of 32 and 48 bytes, and a first handshake message of a
few hundred bytes where the server asks no certificate. A session's cell is bounded at 120 KiB of its stored text
(`storage::do_session::CELL_BYTES_LIMIT`), which a full session of 1,024 nonces of the longest form stays under; a
client that meets the bound makes a new handshake or sends a shorter nonce.

Every other authentication refusal is a 401. A request's signature is judged first, under the identity and the session
it names, and only a request whose signature verifies is asked of the store: so a request refused at its signature is
`ERR_INVALID_AUTH` whatever session it names, costs no storage call and leaves the session as it was. The store is then
asked one thing: is that session live, is it that identity's, and is this its nonce's first use. A nonce used once is
refused after (`ERR_REPLAYED_REQUEST`). What each store holds of that is under
[Session storage backends](#session-storage-backends).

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
A work decline is this host's, not the payer's: not judged, 422 `ERR_PAYMENT_WORK`
(`WorkNotJudged`), with the quote kept.
The bound is per input, not per request. The Worker's configured CPU cap bounds
total request work (Paid defaults to 30 seconds); this release adds no request clock.

The stock door reads a multipart payment through `process_payment_with_storage_and_body`
(or `process_payment_with_storage_signed_and_body`): pass the body the auth entry point
returned, and hand the handler the returned `PaymentRequestBody` (the part `body` and its
content type for a payment sent in a multipart body, the request's body as it came
otherwise). Its 402 names `header,multipart`. The entry points given the request alone
read the `x-bsv-payment` header and name `header`: each 402 names only the transports its
door reads. A host that keeps the header-only entry point (`process_payment_with_storage` or `process_payment_with_storage_signed`) on this release advertises the header alone on its 402 (that entry point reads no body): to keep offering multipart, call the `_and_body` entry point (`process_payment_with_storage_and_body` or `process_payment_with_storage_signed_and_body`). The payment part is the one named `x-bsv-payment` (the reference's
`multipartPayment.ts`), read under the door's figure; the part `body` is handed on intact;
the whole content type as the reference's client signs it and the media type alone are both
verified. Under the media type alone the signed body must open with the boundary the content type
names: a request whose body does not is refused as a signature that does not verify (401
`ERR_INVALID_AUTH`). A content type that gives the boundary parameter twice, in any letter case,
names no boundary and is refused so. A multipart request with no part named `x-bsv-payment` (a form with no part at all
included) is no payment, as the reference's door reads it: the 402 challenge.

The largest payment a payer can make through this door, by transport:
- In a multipart body: `DEFAULT_PAYMENT_BYTES_LIMIT`, 614,400 bytes of decoded transaction: the door's figure,
  measured on the bytes the part's `transaction` member decodes to. The part as presented is read up to the base64 of
  that figure and 4,096 bytes for the JSON's other members; a longer part is 413 `ERR_PAYMENT_SIZE`, not judged, with no
  size named. The
  request's body as a whole is bound by the auth layer (`BodyBounds`, 8 MiB by default) and by
  the zone's Cloudflare plan (100 MB on Free and Pro).
- In the `x-bsv-payment` header: under 96,000 bytes of decoded transaction. Cloudflare takes at most
  128 KB of request headers in total ("Request header size | 128 KB (total)",
  https://developers.cloudflare.com/workers/platform/limits/), the payment travels as base64
  (4 characters for 3 bytes: 128,000 × 3 / 4 = 96,000) inside JSON, and the request's other
  headers (the BRC-104 auth headers among them) share the same 128 KB.

So a payment larger than about 90 KB goes by multipart, which is why the door reads it.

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
128 MB, and expects the door to answer each of them 413 at the default.

## Quick start

```rust
use bsv_middleware_cloudflare::{
    process_auth, sign_json_response,
    middleware::auth::{AuthMiddlewareOptions, AuthResult, handle_cors_preflight},
};
use worker::*;

#[event(fetch)]
pub async fn main(req: Request, env: Env, _ctx: Context) -> Result<Response> {
    if req.method() == Method::Options {
        return handle_cors_preflight();
    }

    let opts = AuthMiddlewareOptions {
        server_private_key: env.secret("SERVER_PRIVATE_KEY")?.to_string(),
        allow_unauthenticated: false,
        session_ttl_seconds: 3600,
        ..Default::default()
    };

    let (auth, req, session, _body) = match process_auth(req, &env, &opts).await
        .map_err(|e| Error::from(e.to_string()))?
    {
        AuthResult::Authenticated { context, request, session, body } => (context, request, session, body),
        AuthResult::Response(resp) => return Ok(resp),
    };

    let body = serde_json::json!({ "identity": auth.identity_key });
    match session {
        Some(ref s) => sign_json_response(&body, 200, &[], s)
            .map_err(|e| Error::from(e.to_string())),
        None => Response::from_json(&body),
    }
}
```

See `examples/basic_server.rs` for auth + payment together. The wallet storage server a door hands its payments to is
the host's own choice: the example reads its URL from the host's `STORAGE_URL` and passes it to
`PaymentMiddlewareOptions::with_storage_url`. `PaymentMiddlewareOptions::new` takes the reference's public server,
`WorkerStorageClient::MAINNET_URL`.

## Cloudflare bindings

```toml
# wrangler.toml
[[kv_namespaces]]
binding = "AUTH_SESSIONS"
id = "<your-kv-id>"

[[kv_namespaces]]
binding = "PAYMENTS"           # only needed if you use the payment middleware
id = "<your-kv-id>"
```

Secret: `wrangler secret put SERVER_PRIVATE_KEY` (64-char hex secp256k1 private key).

## Features

| Feature | Default | Pulls in |
|---|---|---|
| `refund` | off | `bsv-middleware-core/refund` (`ripemd`) - enables `refund::issue_refund` for BRC-41 partial refunds, and `refund::issue_refund_from_payment` (a refund whose one input is the payment's output, at most `refund::largest_full_refund` of it; it needs a storage server that lets an output received as a wallet payment be named as an input, as the `bsv-wallet-infra-cloudflare` server does, and the default server is not established to) with `refund::refund_status` (0.8.0); `refund::refund_derivation` and `refund::recover_refund`, `refund::issue_refund_with_derivation` and `refund::recover_refund_by_derivation` (0.8.1); `refund::issue_refund_with_options` (0.8.5); see [Refunds](#refunds) |
| `d1-claims` | off | `worker/d1` - enables exact payment-prefix bindings and idempotency claims on D1 |

## Refunds

Feature `refund`. A refund pays the client's BRC-29 key, with the server as sender, under a derivation prefix and
suffix. From 0.8.1 that derivation is known before the call, so a door that did not receive the storage server's answer
can rebuild the refund's receipt (`RefundInfo`) from the payment.

**The storage server is the host's own choice.** Every refund call takes its URL (`storage_url`); `None` is the
reference's public server, `WorkerStorageClient::MAINNET_URL`. A refund goes through the server that holds the coins it
spends.

**What the client signs (0.8.5).** A refund from the server's own coins (`issue_refund`, `issue_refund_with_derivation`,
`issue_refund_with_options`) is built by the storage server, which chooses the coins and adds the change. Before the
client signs it:

- Output 0 is the refund asked, at its script and amount, and it is there once.
- Every other output is change, to a script the client derives itself under the wallet's own key from the derivation the
  server names, or the one charge of the server's that the host's cap admits.
- Every input's amount and script are read from its source transaction in the action's `inputBeef`, whose hash is the
  outpoint's txid.
- The fee, inputs less outputs, is within a bound: the refund's size at 500 satoshis per 1,000 bytes
  (`REFUND_FEE_BOUND_SATS_PER_KB`), rounded up, or at the rate the host sets. One coin, the refund and its change are
  held to 113 satoshis; a server that builds at 101 satoshis per 1,000 bytes asks 23.
- Whatever the refund's size, the fee is at most 2,000 satoshis (`REFUND_FEE_CAP_SATS`), or the cap the host sets
  (`RefundOptions::with_fee_cap`).
- It spends at most 100 coins (`REFUND_INPUTS_LIMIT`) and carries at most 16 change outputs
  (`REFUND_CHANGE_OUTPUTS_LIMIT`). A refund that needs more coins is made once the wallet has merged some, or from the
  payment (`issue_refund_from_payment`).

Any other action is not signed and nothing is sent. It is aborted at the server, so its coins are free again, and the
call answers `RefundError::CreateAction`. `RefundError::refused_action()` reads it as a `RefusedAction`: `rule`, the rule
that was not kept (`RefusedRule`; for a charge, its `satoshis`, the `purpose` the server stated and the host's `cap`),
and `abort_error`, why the action could not be aborted when it could not. A signing that fails aborts the action too.
From a payment, the text of `UnexpectedTemplate`, `Signing` and `NotSent` says why an abort failed.
An input whose source transaction the `inputBeef` names by its id alone is `RefusedRule::Input`: the action is aborted
and nothing was sent, so presenting the refund again is safe.

**The server's answers (0.8.5).** Every refund, recovery and status reads these answers of the storage server once their
BRC-104 signature verifies, for this request, under the identity key the server gave in the session's handshake:
`makeAvailable`, `findOrInsertUser`, `createAction`, `processAction`, `abortAction`, `listActions` and `getBeefForTxid`.
What a reply that does not verify comes to is by its call:

| Call | Answer |
|---|---|
| `createAction` | `RefundError::CreateAction` (from a payment, `PaymentRefundError::Refund` holding it): nothing is signed and no abort is sent, since the action it names is not one the client can trust; coins the server holds for it stay held until the server releases them |
| `processAction` | `ProcessAction`: the refund may have been sent, and the door recovers it |
| `abortAction` | the abort's failure, told in the refund's error |
| `listActions` | `PaymentRefundError::ListActions`: the listing says nothing, and the door asks again |
| `getBeefForTxid` | the transaction is not served: a refund that stands is `RefundStands`, its receipt read later |
| `makeAvailable`, `findOrInsertUser` | the call that opened the session fails, before any refund is asked |

A reply with an HTTP status outside 200 to 299 is the call's failure, its text the server's words.
`relinquishOutput`'s answer is not read: the call is best effort. The other calls of `WorkerStorageClient` read a reply
as they did; its `*_typed` calls answer from the server's verified answer alone.

**A storage server's charge.** WITH NO CAP SET, A CHARGE IS REFUSED: from 0.8.5 a refund from the server's own coins
through a storage server that adds a charge answers the refusal above until the host sets a cap. A host whose server
charges issues with `issue_refund_with_options`:

```rust,ignore
let options = RefundOptions::new()
    .with_storage_charge_cap(1_000) // the most one refund may carry as the server's charge, in satoshis
    .with_fee_rate(500)             // satoshis per 1,000 bytes; optional
    .with_fee_cap(2_000);           // the most one refund pays as fee, in satoshis; optional
match issue_refund_with_options(key, client, amount, "refund", Some(url), &prefix, &suffix, &options).await {
    // `spend.fee`, `spend.charge` (its satoshis and stated purpose), `spend.change` and `spend.change_outputs`
    Ok(issued) => { log(&issued.spend); hand(issued.refund) }
    Err(e) => match e.refused_action().map(|refused| refused.rule) {
        Some(RefusedRule::Charge { satoshis, purpose, .. }) => tell_the_operator(satoshis, &purpose),
        _ => return Err(e),
    },
}
```

One charge is accepted, at most the cap, and only with a purpose stated. A host sets the fee rate above its server's
own: a change too small to be worth an output may be left to the fee.

**What left the wallet beside the refund.** `issue_refund_with_options`, `issue_refund_with_spend` (`issue_refund`'s
arguments) and `issue_refund_from_payment_with_spend` (`issue_refund_from_payment`'s) answer a `RefundWithSpend`: the
`refund` (`RefundInfo`) and its `spend`, the fee, the charge and the change; with the refund they are all of the coins
spent. `spend.change_outputs` names each change output (`ChangeOutput`): its `vout`, its `satoshis` and its
`derivation_prefix` and `derivation_suffix`. The output pays the wallet's own BRC-29 key (protocol
`[2, "3241645161d8"]`, key ID `<derivation_prefix> <derivation_suffix>`, counterparty `self`), so a host that saves the
four can spend it with its server key. On any receipt, `RefundInfo::beside_refund()` reads the fee and what the outputs
after the refund hold from the transaction itself (`None` where the receipt does not carry the source of every input).

`issue_refund_from_payment` spends the payment's output alone, at a fixed fee of 23 satoshis, and admits no charge.

**The rule** (`refund::refund_derivation`, used by every refund `refund::issue_refund_from_payment` makes, full or
partial): prefix = standard base64 (padded) of SHA-256 over the ASCII bytes `bsv-middleware refund v1 prefix ` followed
by the outpoint as `<txid in lowercase hex>.<vout in decimal>`; suffix = the same with `bsv-middleware refund v1 suffix `.
Nothing in it is secret: the output's public key takes the server's private key or the client's, and its private key
the client's, so someone who knows the rule, the outpoint and both identity keys can neither derive the key nor link the
output. The prefix is therefore not a nonce. Known answers:

| outpoint | prefix | suffix |
|---|---|---|
| `4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b.0` | `nVkpn/aHpzJF1U+S/v9+o2+1MbhjlrpFB+lYVpi3uw4=` | `vwXWbCA7/yH7bblrWFmeUmYcp12JwI0n+0DeQ7zGRFM=` |
| `00000000000000000000000000000000000000000000000000000000000000ff.4294967295` | `vRFVdHDhuMGTN1X6V3I0ZqgxZunIS/xnF8CsR0TyLe4=` | `2fE1F2KYCC8LL70cEmw0pLncdozW88jjId0tnN0NFnU=` |

**The door's contract.** Every answer below holds under two conditions, and a door that acts on a recovery's answer
keeps both:

1. **The storage server.** The recoveries need a storage server that lists every `failed` action under the reference's
   failed-actions label and holds a refund it may still send at a status one of the two listings returns, as
   `bsv-wallet-infra-cloudflare` 0.7.11 and later does. `bsv-wallet-infra-cloudflare` 0.7.10 and earlier answer that
   label with their ordinary listing. A recovery that sees an action under it at another status answers `ListActions`,
   but when every refund under the label is `failed` it cannot tell, and `recover_refund_by_derivation` answers
   `Ok(None)` for a refund the server failed after it was handed over and may still send. The reference's storage
   holds a failed action its wallet's owner asks to unfail (`listFailedActions` with `unfail`) at the status `unfail`,
   which neither listing returns.
2. **The caller serializes issue and recovery per refund.** It issues again only when no earlier issue of this refund
   can still be running, it holds one claim per refund, and IT BOUNDS HOW OFTEN IT ISSUES ONE REFUND AGAIN: a handful
   of attempts, far below 200 ("How a recovery reads an action"); after its bound it holds its claim and issues nothing
   more by itself.

BY DERIVATION, a door MAY issue again under a NEW derivation on `recover_refund_by_derivation`'s `Ok(None)` ONLY UNDER
BOTH CONDITIONS. It is advised not to: it holds the claim, and refunds from the payment (`issue_refund_from_payment`
with `recover_refund`), ALSO ONLY UNDER BOTH CONDITIONS (the storage server lists every `failed` action and any refund
it may still send, and no earlier issue of this refund can still be running), since a refund under the derivation
may spend other coins than the payment's output; from the payment, a second issue spends the same output and cannot pay
twice. A door that does not keep both holds its claim and issues nothing. The recovery by derivation is for recovering a
receipt.

**How a recovery reads an action.** Each action under the label is TAKEN (`sending`, `unproven`, `completed`, with a
txid, its output 0 paying the client's key), `failed` WITH A TXID (handed to the server, which may still send it,
whatever else it lists), NOT YET DECIDED (`unsigned`, `unprocessed`, `nosend`, `nonfinal`, any other status, a taken one
with no txid, or one not `failed` whose output 0, or its locking script, the listing leaves out or lists as the empty
string; by derivation, one whose listed output 0 pays another key), or NOT COUNTED (`failed` with no txid, whatever its
outputs; from a payment, an action whose listed output 0 pays another key, or whose transaction spends another
output). Every action but a not-counted one is LIVE. The label of a derivation is that derivation's alone, so by
derivation an action under it that pays another key is a refund under the same derivation to another client key:
call `recover_refund_by_derivation` with the client key the issue used. From a payment such an action is not this
refund and is NOT COUNTED AT ANY STATUS: a refund issued again spends the same output, so at most one is mined; a
`failed` action is classed by its txid alone among the actions that are this refund's. Actions that carry one txid,
in one listing or both, are ONE REFUND, at the most advanced status any of them shows (`completed` over `unproven`
over `sending` over any other status over `failed`): a txid listed more than once is not by itself a fault, UP TO A
BOUND. The same full refund issued again is the same transaction: one txid, another action on the storage server. A
listing reads up to 199 actions of one txid as one refund; from 200 actions of one txid at one status, once they fill
two pages in a row, the second page repeats the first and the listing answers `ListActions`, as for a storage server
that does not page: the two cannot be told apart from the listing. So a door bounds how often it issues one refund
again (the door's contract): a handful of attempts, far below 200; after its bound it holds its claim and issues
nothing more by itself.

**When a door calls each recovery.**

- `refund::recover_refund(server_key, client_identity_key, &payment, storage_url)`: after
  `PaymentRefundError::ProcessAction`, after `PaymentRefundError::SendFailed`, and on a restart with a refund whose
  outcome is unknown, under the door's contract. It lists every action under the refund's label
  (`refund <txid>.<vout>`), the failed ones too, keeps those whose output 0 pays the rule's key (or is not listed, or
  lists the empty string as its script) and whose transaction, when its bytes can be read, spends the payment, and answers: a `completed` refund (two
  `completed` ones: `RefundStands`); otherwise a receipt ONLY WHEN EXACTLY ONE REFUND IS TAKEN AND NOTHING ELSE LIVE
  STANDS UNDER THE LABEL; anything live beside a taken one, `RefundStands` with every txid known (they spend one
  output, so at most one is mined, and which one the chain takes is not decided: call again when one is mined); with
  none taken, `RefundStands` for one not yet decided. `Ok(None)` otherwise: none taken and none undecided, perhaps
  `failed` refunds, however many, with a txid or without, up to the listing's bound (199 actions of one txid; from
  200 at one status, `ListActions`: "How a recovery reads an action"). A refund issued again spends the same output
  as any refund the server sends after all, so issuing again cannot pay twice. A failed one may still come back and be
  the one mined: after issuing again, a door calls `recover_refund` again later, and when it answers a receipt whose
  txid differs from the one the door handed over, the door hands over that receipt. The receipt is the same refund `Ok`
  returns (txid, derivation, amount, sender); its AtomicBEEF may differ from `Ok`'s bytes (once the refund is mined it
  carries the refund's own proof). A receipt recovered from a `sending` or `unproven` refund can still end failed, as
  `Ok`'s can.
- Both recoveries read the listing until it holds still. A ROUND IS FOUR LISTINGS: the label alone, the label beside
  the reference's failed-actions label, the label alone again, and beside it again. Each listing reads every page (100
  actions a page, by offset, until the server's `totalActions` is reached or a page comes back short); more than
  1,000 actions under one refund's label is `PaymentRefundError::ListActions`, and so is a listing whose paging cannot
  be trusted: one with a page that repeats an earlier page (each action's txid and status, in order, with a txid
  among them), one that reads more actions than the server's `totalActions`, or one that comes back short before that
  count is read. A round counts only when the first and
  third listings list the same actions at the same statuses and the second and fourth do (an action in both the
  label's listing and the failed one is one refund, at its status under the label);
  after three rounds that never count, `PaymentRefundError::ListActions` (issue nothing, call again later). A round
  can still miss an action whose status changes and changes back between its listings. An action the failed-actions
  listing returns at a status other than `failed` is `ListActions`: the storage server does not serve that label.
- `refund::issue_refund_with_derivation(..., derivation_prefix, derivation_suffix)`: the older path (a refund from the
  server's own coins) under a derivation the door chose and SAVED BEFORE THE CALL (two standard base64 strings of 1 to
  64 bytes each); `refund::recover_refund_by_derivation` rebuilds its receipt from that derivation, under the door's
  contract, called with the client key the issue used. It lists every action under the derivation's label, the failed
  ones too, and answers: a `completed` refund
  (of two, which come only from a derivation used twice, the one whose txid is the smaller as lowercase hex text,
  whatever the order the server lists them in: a derivation used twice can pay twice, and no recovery undoes it);
  otherwise a receipt ONLY WHEN EXACTLY ONE REFUND IS TAKEN AND NOTHING ELSE LIVE STANDS UNDER THE LABEL; anything live
  beside a taken one, `RefundStands` with every txid known (the refunds of this path spend other coins, so both can be
  mined); with none taken, `RefundStands` for a `failed` refund with a txid, one not yet decided, or one that pays
  another key (with its txid when it has one). `Ok(None)` ONLY
  WHEN NO ACTION THE LISTINGS RETURN UNDER THE LABEL WAS EVER HANDED TO THE SERVER (none listed, or `failed` with no
  txid): the door MAY issue again under a NEW derivation ONLY UNDER BOTH CONDITIONS of the door's contract, and is
  advised to hold the claim and refund from the payment, under both too (above). A refund the server answered `failed`
  after it was handed over STANDS on this path for as long as the server lists it so: the recovery answers `RefundStands` each time,
  and the door holds its claim, an unpaid refund, and issues no other for it, from its coins or from the payment. It
  ends when the server lists the refund as taken. A refund made from the payment from the start
  (`issue_refund_from_payment`) has an end of its own: after a `failed` one, `recover_refund` answers `Ok(None)` and a
  second issue spends the same output. `refund::issue_refund` is
  superseded. From `issue_refund` and `issue_refund_with_derivation`, `RefundError::BeefConstruction` MEANS NOT SENT;
  `RefundError::ProcessAction` (a failed call, or the server's `failed` answer for the refund) MEANS IT MAY HAVE BEEN
  SENT. After it a door on the saved-derivation path calls `recover_refund_by_derivation`: a receipt means the refund
  was taken; `PaymentRefundError::RefundStands` means it stands; `None` means no refund under the derivation was ever
  handed to the server, on which the door's contract above decides. After `ProcessAction` from plain `issue_refund`,
  which has no recovery, a door holds the claim. `bsv-wallet-infra-cloudflare` answers `failed` for a refund its own
  check refused before any broadcast, and does not broadcast it; the error carries the server's answer, not what the
  server did.

**`PaymentRefundError::RefundStands { txids, debug }`** is answered by a recovery alone. IT FOLLOWS A SEND: THE REFUND
STANDS ON THE SERVER AND ITS RECEIPT CANNOT BE ASSEMBLED NOW. A DOOR MUST NOT ISSUE ANOTHER REFUND ON IT: it keeps what
it owes and calls the recovery again later. It is the answer when a `getBeefForTxid` call fails, when the server does
not serve the refund or an unproven ancestor of it, when the transaction served does not match its listing, and for
the refunds each recovery's rule above names (with every txid known; none for an action not yet signed). While the
payment is unproven, a storage server that serves one transaction a call (`bsv-wallet-infra-cloudflare`) usually cannot
serve the payment's own ancestors, so a recovery answers `RefundStands` until the payment is mined: the usual case for
a refund made soon after its payment. No recovery answers `RefundError::BeefConstruction`.

```rust,ignore
match issue_refund_from_payment(key, client, &payment, paid, amount, "refund", "door", Some(url)).await {
    Ok(receipt) => hand(receipt),
    Err(PaymentRefundError::ProcessAction { .. } | PaymentRefundError::SendFailed { .. }) => {
        match recover_refund(key, client, &payment, Some(url)).await {
            Ok(Some(receipt)) => hand(receipt),
            // Under the door's contract, no refund of the payment stands: a refund issued again
            // spends the same output. After issuing again, call `recover_refund` again later and
            // hand over the receipt it then answers when its txid differs.
            Ok(None) => issue_again(),
            // The refund stands: keep the claim, call again later, issue no other.
            Err(PaymentRefundError::RefundStands { .. }) => keep_the_claim(),
            Err(e) => return Err(e),
        }
    }
    // `InputUnavailable`: "When issuing again ends", below. Any variant a later version adds
    // (the enum is `non_exhaustive`) may have been sent: issue no other.
    Err(e) => return Err(e),
}
```

**What a door does on each answer.**

| Answer | From | A door |
|---|---|---|
| `RefundError::KeyDerivation`, `CreateAction`, `Signing` | `issue_refund`, `issue_refund_with_derivation`, `issue_refund_with_options` | NOT SENT: answered before `processAction`. `refused_action()` on `CreateAction` tells an action the client did not sign, and why |
| `RefundError::BeefConstruction` | `issue_refund`, `issue_refund_with_derivation`, `issue_refund_with_options` | NOT SENT |
| `RefundError::ProcessAction` | `issue_refund`, `issue_refund_with_derivation`, `issue_refund_with_options` | MAY HAVE BEEN SENT: `recover_refund_by_derivation` with the saved derivation; from `issue_refund`, hold the claim |
| `PaymentRefundError::InvalidOutpoint`, `ZeroAmount`, `AboveLargest`, `Refund(_)` | `issue_refund_from_payment` | NOT SENT: answered before any call, or (`Refund(_)`) before `processAction` |
| `PaymentRefundError::NotSent`, `NamedInputsShort`, `UnexpectedTemplate` | `issue_refund_from_payment` | NOT SENT |
| `PaymentRefundError::InputUnavailable` | `issue_refund_from_payment` | NOT SENT by this call; an earlier refund may hold the output: `recover_refund` first |
| `PaymentRefundError::ProcessAction`, `SendFailed` | `issue_refund_from_payment` | MAY HAVE BEEN SENT: `recover_refund` |
| `PaymentRefundError::InvalidOutpoint` (`recover_refund` alone), `Refund(KeyDerivation)` | `recover_refund`, `recover_refund_by_derivation` | answered before any call: nothing was read; mend the arguments |
| `PaymentRefundError::ListActions` | `recover_refund`, `recover_refund_by_derivation`, `refund_status` | UNKNOWN: issue nothing, call again later (a failed call; more than 1,000 actions under the label; a listing whose paging cannot be trusted, among them 200 or more actions of one txid at one status filling two pages in a row; a listing that changed while it was read; a server that does not serve the failed-actions label) |
| `PaymentRefundError::RefundStands` | `recover_refund`, `recover_refund_by_derivation` | STANDS: issue no other, call again later |
| `Ok(Some(receipt))` | `recover_refund`, `recover_refund_by_derivation` | TAKEN: hand the receipt |
| `Ok(None)` | `recover_refund` | UNDER THE DOOR'S CONTRACT (both conditions): none taken and none undecided; perhaps failed ones, however many up to the listing's bound (199 actions of one txid; from 200 at one status, `ListActions`): issue again from the payment (it spends the same output and cannot pay twice), a handful of times at most, far below 200, then hold the claim and issue nothing more by itself; call `recover_refund` again later, and hand over the receipt it then answers when its txid differs. `InputUnavailable` on that issue: "When issuing again ends" (below) |
| `Ok(None)` | `recover_refund_by_derivation`, called with the client key the issue used | no refund under the derivation was ever handed to the server. A door MAY issue again under a NEW derivation ONLY UNDER BOTH CONDITIONS OF THE DOOR'S CONTRACT; it is advised to hold the claim and refund from the payment (`issue_refund_from_payment` with `recover_refund`), under both conditions too, where a second issue cannot pay twice |
| any variant a later version adds (the enum is `non_exhaustive`) | any | a wildcard arm: MAY HAVE BEEN SENT; issue no other |

**When issuing again ends.** From a payment, a door that issues again on `recover_refund`'s `Ok(None)` may be answered
`PaymentRefundError::InputUnavailable`; it then calls `recover_refund` first, and when that answers `Ok(None)` again,
`PaymentRefundError::input_unavailable_reason()` decides, as `bsv-wallet-infra-cloudflare` states its reasons:

- `HeldByAction`: the payment's output is locked by an action not yet signed (or was taken by another call as the
  server read it): wait (at least 35 minutes on `bsv-wallet-infra-cloudflare`, below) and issue again.
- `Spent`: the payment's output is spent by an action past signing, or marked spent; with the recovery answering
  `Ok(None)`, it is spent by something no recovery lists as this refund: STOP, hold the claim, issue nothing more.
- `SourcePending`: the payment's transaction is not completed (it waits on its send, its proof or its broadcast
  request, or is not yet signed): issue again later.
- `Unknown` (the server holds no such output for this wallet), `SourceFailed` (the payment's transaction failed, or
  its broadcast was refused), or no reason stated: stop, hold the claim, issue nothing more.

**A held output.** `PaymentRefundError::input_unavailable_reason()` gives the storage server's reason for
`InputUnavailable` (`data.reason` of its `ERR_INPUT_UNAVAILABLE` refusal). With `HeldByAction` the payment's output is held
by an action left unsigned: `bsv-wallet-infra-cloudflare` releases it 30 minutes after that action was last updated, its
monitor running every 5 minutes, so a door answers "wait" with a `Retry-After` of at least 35 minutes. Another storage
server may use another age. `PaymentRefundError::NamedInputsShort` (the output does not cover the refund and the fee)
never follows a send.

**Migration from 0.8.0.** A refund from a payment issued by 0.8.0 (before the stated derivation) is not found by
`recover_refund`: it answers `None`, and issuing again answers `InputUnavailable` with reason `spent`: that refund's
receipt is the one 0.8.0 returned.

## Parity with Express middleware

All error codes, HTTP statuses, and header names match the Express versions:

| Concern | Express | Rust |
|---|---|---|
| Auth error codes | `UNAUTHORIZED`, `ERR_INVALID_AUTH`, `ERR_SESSION_NOT_FOUND`, `ERR_AUTH_MALFORMED` | identical |
| Payment error codes | `ERR_PAYMENT_REQUIRED`, `ERR_MALFORMED_PAYMENT`, `ERR_INVALID_DERIVATION_PREFIX`, `ERR_PAYMENT_FAILED` | identical |
| Headers | `x-bsv-auth-*`, `x-bsv-payment-*` | identical |
| HTTP statuses | 400 / 401 / 402 / 500 | claim-store faults: 503 `ERR_PAYMENT_UNAVAILABLE`, `retryable: true`, `Retry-After: 5`, quote and prefix kept; plus, at the verifying doors (`verify_brc29_payment*`; never at the stock door, whose output check asks no header service), 503 `ERR_HEADER_SERVICE_UNAVAILABLE` when the header service cannot answer (the quote kept); a payment that cannot be verified for the payer's reason (invalid BEEF, a refused spend, no proof) is 400 `ERR_INVALID_PAYMENT` with the quote kept (0.5.0); every authentication refusal is an `AuthResult::Response` (0.4.1), never an `Err`: 401, or 400 `ERR_AUTH_MALFORMED` for a nonce or a handshake past its shape |

Known divergences (architectural, not bugs):
- **Response signing is explicit.** Callers invoke `sign_json_response` rather than relying on `res.json` interception.
- **Pluggable storage via `SessionStorage`.** Express lets you swap `SessionManager`; here the equivalent seam is `SessionStorage` for auth and `PaymentPrefixStore` for payments. Use `D1PrefixStore` for exact payment enforcement; `KvPrefixStore` has the G3 consistency window.
- **No injectable logger.** Use `console_log!` / `console_error!` from the `worker` crate at call sites if needed.
- **Payment internalizes via HTTP to a wallet storage server**, not a local `WalletInterface`. Required for Workers (no local wallet possible).
- **No SPV on the middleware's own path.** `process_payment_with_storage` checks output 0's script and amount and nothing else about the transaction: no merkle proof is checked against a block header there. Whether the payment is real and confirmable is left to the wallet storage server's `internalizeAction`, which this crate does not verify. Run `verify_brc29_payment` (through a header service) before it when a proof must be checked.

Where this crate answers more strictly than the reference:
- **Auth replay protection.** This crate uses each `(session nonce, x-bsv-auth-nonce)` pair once and answers a second use `401 ERR_REPLAYED_REQUEST`; the reference claims it in its session manager after the signature too (`Peer.ts:1424-1435` at ts-stack 57c5f130) and sends no answer. What each store holds of it is under [Session storage backends](#session-storage-backends).
- **Every authentication refusal is an answer (0.4.1), a 401 but for the [malformed request](#a-malformed-authentication-request-400-before-any-storage-call)'s 400.** The reference answers `401 UNAUTHORIZED` only when no auth headers are present; a general message its SDK refuses (another identity's key over the session, a bad signature, a session that never completed its handshake) is swallowed by the `Peer` and never answered. Here each of those is `401 ERR_INVALID_AUTH` (`ERR_SESSION_NOT_FOUND` for an unknown session), from `process_auth*` as an `AuthResult::Response` with CORS, so `AuthFetch`-class clients re-handshake; an `Err` from `process_auth*` is a fault (storage, the server's key, the transport), the host's 500.
- **`accepted` gate.** As the reference's door (`payment-express-middleware/src/index.ts:166-175`, `:306-308`): a wallet result that is not newly accepted (`accepted` not `true`, or `isMerge` present and not `false`) is 409 `ERR_PAYMENT_REPLAYED`, never a new challenge, and never reaches the handler; its body also names the payment's `txid`, `derivationPrefix`, `derivationSuffix` and the payer's `senderIdentityKey`, and the door logs one line with the same four, for a payer or a host to settle it by hand. One answer is served instead: `accepted: true, isMerge: true` on a payment presented again after an attempt with it ended in a wallet error at a door of the same claim store (whichever door of that store released it: the claim does not read the door), where the claim store answers `PrefixClaim::Retaken` (`D1PrefixStore` does, `KvPrefixStore` does not) and every door that shares the wallet identity uses that store; the payment is then served once across every door of that store (`docs/REFERENCE-DIFFERENCES.md`). A wallet call that ends in an error is 400 `ERR_PAYMENT_FAILED` with the door's own sentence; the wallet's text is logged alone.
- **The paying output's script.** `payment-express-middleware` 2.1.9 reads output 0's satoshis and refuses below the price with `400 ERR_INVALID_PAYMENT`, and leaves the script to its wallet's signer. Here the storage server is not a signer, so output 0 must also pay this server's BRC-29 derived key; a short or misdirected payment gets the reference's `400 ERR_INVALID_PAYMENT` with the quote kept (no fresh challenge, the prefix not consumed), before the storage is called (0.3.8 answered 402 with a fresh challenge; 400 since 0.4.0).
- **M14 payment derivation prefixes.** Each prefix binds its first subject txid forever before any wallet call. Another txid is refused with 400 `ERR_INVALID_DERIVATION_PREFIX`, no fresh challenge, no internalize or refund. The same txid is refused while held or served, with the reference's 409 `ERR_PAYMENT_REPLAYED` ("This payment was already used."); an internalize error releases only its own attempt for an identical retry. Wallet rejection keeps the binding held. `process_payment` was removed in 0.7.0.

## Consumers

Known production consumers using BRC-103/104 auth + dynamic pricing + optional refund:

- `bsv-messagebox-cloudflare` - BSV peer-to-peer messaging service (upcoming public release)
- Various agents (image gen, LLM inference) that pre-charge and refund on upstream failure

## License

Dual-licensed under MIT or Apache-2.0 at your option. See [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).

## Session lane (0.3.4, opt-in)

One BRC-103/104 handshake per origin, then a LANE: `process_auth_lane(req, &env, &options, "AUTH_SESSION_STORE")`
serves calls that carry `x-low-session` (the lane id), `x-low-session-identity`, `x-low-session-n` (the client's
counter) and `x-low-session-mac` (`HMAC-SHA256(K, n ‖ "METHOD path?query" ‖ 0x00 ‖ sha256(body))`) with ZERO wallet
calls and one Durable Object round trip, and answers `LaneAuthResult::Laned { context, request, body, lane }`;
everything else is `LaneAuthResult::Reference(AuthResult)` or `LaneAuthResult::Offered { auth, offer }`, the unchanged
reference outcome. The client's FIRST BRC-104-signed general message carrying the explicit ask (`x-low-lane-ask`) on a
server with `options.session_lane = Some(..)` is answered `Offered`: the server attaches the offer to that message's
SIGNED reply as the `x-bsv-lane-offer` header (base64 JSON `{id, expiresAt, salt, ask}`, a header a reference client
ignores, exposed cross-origin); the unsigned handshake never mints. Both sides derive
`K = HMAC-SHA256(salt, label ‖ id ‖ clientMessageNonce ‖ serverSessionNonce)` from that message's own `x-bsv-auth-nonce`
and the server's session nonce. Seal a laned answer with
`seal_lane_response(&value, status, &lane)` (`x-low-session-n`, `x-low-session-mac`, `no-store`). Refusals are
401 `{status:"error", code:"ERR_SESSION_REFUSED", reason}` (`unknown-session` / `expired` / `replay` / `bad-mac` /
`malformed`; 503 `lane-unavailable` when the store cannot be asked). The KV backend keeps no lanes (never offers
one, answers a laned call 503 `lane-unsupported`). The pure rules live in `middleware::session_lane`; the MAC
vectors are `tests/fixtures/session_lane.vectors.json` (emitted by the module's own test, sha256-pinned; a client
pins the same bytes). Designed for the relay adopter: its lane, generalized to HTTP-only servers.

## Payment verification before internalize (0.3.6; the reader since 0.5.0)

`verify_brc29_payment(server_key, sender_identity_key, derivation_prefix, derivation_suffix, &tx_bytes, output_index, required_satoshis, header_url)`
proves, before any wallet call, that the payment *pays this server correctly* and is *real and confirmable*.
`verify_brc29_payment_verified(..)` (0.5.0) answers the same with the subject's txid beside the amount
(`VerifiedPayment { satoshis, txid }`), so a host records the payment without parsing the BEEF a second time.

**The payment's bytes.** A payment of at most `DEFAULT_PAYMENT_BYTES_LIMIT` bytes is read through the streaming
reader of bsv-rs twice, for its structure alone and then with its scripts run, one element in hand (and since 0.8.3
read whole once more by the library's in-memory reader under the proportional parse budget, at most 96 times its
bytes, for its proofs' roots and the settlement of each unproven coin's era), and a refusal of the bytes names the
offset and the reader's kind; a longer one is not judged, 413 `ERR_PAYMENT_SIZE` (above). This crate carries no count
bound.

The check runs, in order:

1. **Configuration**: `header_url` must name a header service (below), else `NoHeaderService` before the bytes are read.
2. **The bytes** (the core's reader, `bsv_middleware_core`, its structure alone): the payment is Atomic BEEF (else
   `NotAtomic`: send the same payment as Atomic BEEF) and valid: every unproven transaction's inputs name earlier transactions; an Atomic subject is the tip of its
   ancestry. Invalid bytes are `Unverifiable` with `InvalidBeef { offset, kind, .. }`, at the soonest fault in stream
   order.
3. **Script + amount** (`verify_brc29_payment_output` runs this alone, offline): the subject's output's locking script
   equals the P2PKH script of the BRC-29 key derived from (server identity, sender identity, prefix, suffix) via
   `expected_brc29_locking_script`, and carries at least `required_satoshis`. One byte-compare rejects underpayment,
   zero-sat outputs, outputs paying any other key, a transaction built for another quote nonce, and a transaction built
   for another server.
4. **A proof is present**: no BUMP, or an ancestry that reaches no proof, is `Unverifiable` with `NoProof { txid }`
   (the transaction whose proof is absent). A transaction with no input is invalid bytes, refused by the reader in
   check 2 as `InvalidBeef { kind: "NoInputs", .. }` at its leading byte (bsv-rs 0.4.1; 0.4.0's reader read it as
   valid with no root and this check refused it). The payer's side either way (ruled 2026-10-09): the server never
   fetches a missing proof; the payer sends a proven BEEF.
5. **SPV**: each distinct merkle root, lowest height first, is checked against block headers from a
   ChainTracks-compatible service, asked for each height the payment's proofs give, once ([the routes it is
   asked](#the-routes-a-header-service-is-asked)), before any script is run and
   before any height of a proof is used. Fail-closed both ways: a root
   the service cannot answer for (outage, timeout, HTTP error, height not yet indexed) is `Unverifiable` with
   `HeaderLookupFailed { height, .. }` (the server's own condition: 503-class, the quote kept, the client retries the
   same payment), and a root that differs from the header is `RootMismatch` (a fraud signal). 0.3.x accepted the first
   case with a logged warning; 0.4.0 fails closed: an unchecked root is not evidence.
6. **The scripts**: every unproven transaction's inputs spend the outputs they name (each unlocking script is executed
   against the parent output the BEEF carries, under the node's word of the spend's era; no transaction creates
   value). A refused spend is `SpendRefused { txid, input, .. }`; a script past this host's memory or work bound is
   not judged (422); a coin's era not settled, or a parent the payment gives by its id alone, is `NotJudged` (422). So
   are the two answers a transaction's own proof cures ([below](#what-a-host-answers)).

> **Warning: a header service URL is required.** The crate ships no header service and never skips SPV silently.
> Pass the base URL of your own ChainTracks-compatible service as `header_url` (for example a ChainTracks deployment
> you run). `None`, `Some("")`, the `DEFAULT_CHAINTRACKS_URL` `.invalid` placeholder (in any case, with or without a
> trailing slash or dot), any other `.invalid` host, a value without an `http(s)://` scheme, or a value whose host the
> gate cannot classify as a real hostname (userinfo, percent-encoding, backslashes, whitespace, non-ASCII, a
> non-numeric port) is refused with `PaymentVerifyError::NoHeaderService` before any other check: fail-closed, never
> a silent skip. The host is normalised before the placeholder comparison, so no spelling of the placeholder reaches
> DNS and surfaces as a lookup error instead of as the misconfiguration it is. Adopters with no header service opt
> out of SPV *by name* with `verify_brc29_payment_structural_only(..)` (the reader's structure with no script run,
> the output, the proof's presence; no root check).

### The routes a header service is asked

The check asks a payment's heights in one call, each height once, at most 1,000 heights a call:

```
POST {header_url}/findHeaderHexForHeights      {"heights":[900000,900001]}
200  {"status":"success","value":[{"height":900000,"hex":"<the 80-byte header, 160 hex characters>"}]}
```

One element answers each height the service holds a header at; a height with no element is one it does not hold, and
its root is unanswered, never denied. A header service may have this route or not: where it answers 404 or 405 the check
reads `GET {header_url}/findHeaderHexForHeight?height=N` instead, one height at a time, each height once. A header
service without the route must answer the `POST` with 404 or 405 to be read this way: any other answer from it is no
answer, and the payment is not judged.

An answer of the route that carries a header at a height not asked, two headers at one height, or a header that is not
80 bytes is not read at all: no root is taken from it, the payment is not judged, and the payer sends the same payment
again.

The check stops asking at the first call the header service does not answer (a 429, any other error status, a failed
fetch, an answer that cannot be read; at the single read, a height it does not hold too). Every root not answered by
then is unanswered, and the payment is not judged: `Unverifiable` with `HeaderLookupFailed { height, .. }` for the lowest
such height, 503 `ERR_HEADER_SERVICE_UNAVAILABLE`, the quote kept, the same payment sent again later. A root already
answered with another root than the proof's is `RootMismatch`.

Each call, by URL or by service binding, is bounded in time and in bytes, and past either it is a call the header service
did not answer:

| Bound | Figure | Constant |
|---|---|---|
| from the request to the last byte of the answer | 10 seconds | `HEADER_SERVICE_TIMEOUT` |
| the answer of a route for one header (its largest is 362 bytes) | 16 KiB | `HEADER_ANSWER_BYTES_LIMIT` |
| the answer of the route for many heights (1,000 heights are 191,030 bytes at most) | 256 KiB | `HEADERS_ANSWER_BYTES_LIMIT` |

A host with a `HeaderService` of its own changes nothing: `merkle_root` is read once a height, up to its first `Err`. One
that can answer many heights in one call implements `HeaderService::merkle_roots`.

### A header service bound as a Worker

A host whose header service is a Worker can bind it by name; a call through a service binding stays on the platform.
The host adds the binding, under a name of its choice:

```toml
[[services]]
binding = "HEADERS"
service = "<your-header-service>"
```

and builds its door with the one constructor:

```rust
let headers = HostHeaderService::resolve(&env, "HEADERS", header_url)?;
let verdict = verify_brc29_payment_verdict(server_key, sender, prefix, suffix, &tx_bytes, 0, price, Some(&headers)).await?;
let satoshis = accept_verdict(verdict)?;
```

For a byte source (the multipart transport's `part.transaction()` among them) the lines are:

```rust
let headers = HostHeaderService::resolve(&env, "HEADERS", header_url)?;
let mut source = part.transaction();
let verified = verify_brc29_payment_source_with_header_service(server_key, sender, part.prefix(), part.suffix(), &mut source, 0, price, Some(&headers), None, None, None).await?;
```

The last three arguments are the work limit (`None`: no bound) and the memory and payment byte limits (`None`: the
defaults), and `verified` is the amount and the payment's txid (`VerifiedPayment { satoshis, txid }`). The answer and the refusals are those of
`verify_brc29_payment_source_with_limits`, which takes a `header_url`:

```rust
pub async fn verify_brc29_payment_source_with_header_service<S: AsyncByteSource, H: HeaderService + ?Sized>(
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
) -> Result<VerifiedPayment, PaymentVerifyError>
```

`resolve` takes the binding where the configuration declares it, and then no request goes to `header_url`; the URL
remains the fallback where there is no service binding of that name; with neither, the answer is `NoHeaderService`. The
bound Worker is asked the paths and queries a URL is, from its root (`POST /findHeaderHexForHeights`, `GET /findHeaderHexForHeight?height=N`,
`/findChainTipHeaderHex`, `/getChain`, `/findHeaderHexForBlockHash?hash=...`), on the placeholder host
`header-service.invalid`, and its answers are read by the same code, a failure as the same `HeaderLookupFailed`. A door
of the core that takes a `HeaderService` (`verify_brc29_payment_stream_with_limits` among them, for a host that names
its own limits) takes `Some(&headers)` too. `HostHeaderService::from(fetcher)` takes a bound service the host already
holds, and `with_chain_params` names another chain than mainnet.

### What a host answers

Every `PaymentVerifyError` means reject without internalizing, no refund owed. `PaymentVerifyError::is_server_side()`
is the one predicate the table needs.

| `PaymentVerifyError` | status | code | the quote |
|---|---|---|---|
| `NoHeaderService` | 500 | `ERR_SERVER_MISCONFIGURED` | fix the deployment |
| `KeyDerivation` (the server's key) | 500 | the host's own | fix the deployment |
| `Unverifiable { reason }`, `is_server_side()` (`HeaderLookupFailed`, `MiningContextUnavailable`) | 503, `Retry-After`: `retry_after_seconds()`, or the host's own wait | `ERR_HEADER_SERVICE_UNAVAILABLE` | kept: retry the SAME payment once the service answers |
| `Unverifiable { reason }`, `is_size_decline()` (`SizeNotJudged`: longer than this host reads of a payment, not judged) | 413 | `ERR_PAYMENT_SIZE`, body `size_decline_body()` | kept: present the same payment again after the next block |
| `Unverifiable { reason }`, `is_memory_decline()` (`MemoryNotJudged`: this host declined memory for a script, not judged) | 422 | `ERR_PAYMENT_MEMORY`, body `memory_decline_body()` | kept: present it again once that transaction has its proof |
| `Unverifiable { reason }`, `is_work_decline()` (`WorkNotJudged`: this host declined work for a script, not judged) | 422 | `ERR_PAYMENT_WORK` | kept: present it again once that transaction has its proof |
| `Unverifiable { reason }`, `is_not_judged()` (`NotJudged`: a spend this check did not settle; its cause in `node_answer()`) | 422 | `ERR_NOT_JUDGED`, body `node_answer_body()` | kept: ask the wallet's door (`internalizeAction`); never replaced by a new payment on this answer alone |
| `Unverifiable { reason }`, `SpendRefused` | 400 | `ERR_PAYMENT_INVALID`, body `node_answer_body()` | kept: by `data.code`. `ERR_SPEND_REFUSED` of the payment itself or of one it rests on: a new payment may be asked for, the refused one's record kept. `ERR_NOT_FINAL`, `ERR_IMMATURE_COINBASE`: present the SAME payment again once it is final, or once the coinbase is mature |
| `Unverifiable { reason }`, the payer's bytes (`NotAtomic`, `InvalidBeef`, `NoProof`, `OutputMissing`, `NoTransaction`, `MalformedTransaction`, the sender's `KeyDerivation`) | 400 | `ERR_PAYMENT_INVALID` | kept: present the same payment again once it is whole, in the form the reason names |
| `Underpaid`, `WrongScript`, `RootMismatch` | 400 | `ERR_PAYMENT_INVALID` | kept |
| `Ok(satoshis)` | serve | | |

Two of the `NotJudged` answers name a transaction and no input, and are cured by that transaction's own proof, save where
the payment spends a coin twice (below). A refusal is of a transaction not yet mined, and these may be mined already:

| the transaction | the answer |
|---|---|
| refused, and the payment's own proofs show it mined: a proof carries it, or carries one that rests on it | not judged, `data.cause` `other` |
| pays a script hash, and its height can lie before Genesis (block 620,538): nothing it rests on is proven at Genesis or later | not judged, `data.cause` `beforeGenesis` |
| pays a script hash, and rests on a transaction proven at Genesis or later | refused, `ERR_SPEND_REFUSED` |
| either of the first two, given with its own proof | judged by that proof: its scripts are not run |

The payer sends the same payment again with that transaction's own proof, and makes no new payment. The text of the first
(`other`) says: "where this transaction's own proof is not in the payment, present the same payment again with it; a
payment that spends a coin twice is not taken with any proof".

A payment whose transactions spend one coin twice is not taken, and no proof cures it. It is answered by the first fault
the check meets: 400 `ERR_PAYMENT_INVALID` (`data.code` `ERR_SPEND_REFUSED`) for the transaction that spends the coin
again; 422 `ERR_NOT_JUDGED` (`other`) where the payment shows that transaction mined; 422 `ERR_PAYMENT_MEMORY`, or 422
`ERR_PAYMENT_WORK` under a work limit the host names, where a script past that bound is met first. Another fault met first
keeps its own answer.

`PaymentVerifyError::retry_after_seconds()` is the wait the header service asked: the `Retry-After` of the call it
refused, in whole seconds; `None` where it asked none, or named a date. This crate's own 503 carries it as
`Retry-After`, and 5 where it is `None`. A host's own `HeaderService` hands its wait on with
`ServiceError::with_retry_after_seconds`.

"The node's word" and "the node" in this file's tables stand for what bsv-rs's verifier answers under the node's
standard rules; no node is asked.

| `header_url` | result |
|---|---|
| `None`, `Some("")`, whitespace only | `Err(NoHeaderService)` |
| the `.invalid` placeholder (trailing slash or dot or not, any case), any `.invalid` host, no `http(s)://` scheme | `Err(NoHeaderService)` |
| userinfo, `%`, `\`, whitespace, control or non-ASCII characters, a non-numeric port, a label that is not a hostname | `Err(NoHeaderService)` |
| service unreachable, HTTP error, unparseable answer, height not indexed | `Err(Unverifiable { reason: HeaderLookupFailed { height, .. } })`, warning logged (fail-closed; 503-class at the host, the quote kept) |
| the header at that height carries a different root | `Err(RootMismatch)` (fail-closed) |
| the header carries the proof's root | `Ok(satoshis)` |

A host whose match on `PaymentVerifyError` has a `_` arm compiles unchanged on 0.5.0 but answers that arm's 400 for a
header outage; add the 503 arm by `is_server_side()`. The 0.3 variants `BadTransaction`, `MissingOutput` and
`BadBeef` are gone (0.5.0): a payer's bytes are an `Unverifiable` reason now, and a `_` arm takes them.

The check itself is the core's (`bsv-middleware-core`) and answers in six words; `accept_verdict` is this crate's one
visible match from them to the table above (`Verified` is the only `Ok(satoshis)`; every other word is the same-named
`Err`, `Unverifiable` included). Callers that want the words themselves use `verify_brc29_payment_verdict` with any
`HeaderService` (`UrlHeaderService::resolve(header_url)` is the gated URL one); none of the words but `Verified` may
be served on. The named opt-out `verify_brc29_payment_structural_only` is the one function that answers `Ok` with
roots unchecked, because its caller asked for exactly that by name.

With `d1-claims`, pass `&D1PrefixStore(&db)` to
`process_payment_with_storage{,_signed}` in place of session storage. Custom doors
call `payment_prefix_gate_hold(env, prefix, txid, agent)` after verification and
before the wallet, keep the `HeldGate::Proceed(hold)`, and sign any
`HeldGate::Refuse` body. After a wallet error, `release_payment_hold(env, hold)`
frees that attempt and no other; on success the hold is dropped and the binding
stays. `SameTransaction` / legacy `Unknown` return 409 `ERR_PAYMENT_REPLAYED`;
`OtherTransaction` returns 400 `ERR_PAYMENT_INVALID`. A fault returns 503
`ERR_PAYMENT_UNAVAILABLE`, `retryable: true`, with the quote and prefix kept,
no fresh challenge, and `Retry-After: 5`; pass `Refuse { status, body, headers }`
through `sign_json_response`. `payment_prefix_gate(.., FaultPosture::Closed)` and
its `PrefixGate` stay for a door that has not moved; `FaultPosture::Open` is
deprecated and returns `Fault` for one compatibility release only. The stock
payment path returns the same 503 on a `PaymentPrefixStore` fault.

**A release frees only the attempt that took the claim (0.8.2).** Every take and
re-take by `payment_prefix_gate_hold`, `take_payment_prefix`, `D1PrefixStore`'s
`take_prefix` and the stock door writes a fresh attempt token (128 bits from the
platform's generator) and hands back a `PrefixHold` (the prefix, the txid, the
token; neither `Clone` nor `Copy`). The release consumes the hold and is
conditional on the token and on the row being held: a release made twice, or
after another attempt has re-taken the prefix, changes nothing and answers
`HoldRelease::Unchanged`; the attempt's own release answers `Freed`. On those
rows `agent` holds the host's label, `#`, then the token as 32 lowercase hex
characters (`my-door#3f9c...`), so an operator's query still shows who took a
claim. One rule tells the two apart: an `agent` carries a token when its last 33
characters are `#` and 32 lowercase hex characters. Every take that writes a
prefix row refuses, before any store call, a label with a control character or
one that rule reads as carrying a token (the token-less `claim_payment_prefix`
and `payment_prefix_gate` included); the token takes also refuse a label holding
`#` (503 at the gate). The release that takes no token (`release_payment_prefix`,
`PaymentPrefixStore::release_prefix`, both deprecated) frees no row taken with a
token and every row the token-less take can write. `claim_payment_nonce` writes
`agent` exactly as its caller gives it, `#` included, and never rewrites a row it
did not take. No migration: the token lives in the existing `agent` column.

`D1PrefixStore` and the core's `MemoryStore` bind a release to its attempt;
`KvPrefixStore` does not: its hold carries no token, and its release frees by
prefix and transaction as 0.8.1 did and answers `HoldRelease::Unbound`. A host
that needs the binding keeps its payment prefixes in `D1PrefixStore`; this
repository does not run the conformance kit on `KvPrefixStore`.

The binding holds for a table once every Worker that writes to it runs this
version: a Worker still on 0.8.1 releases by prefix and transaction alone, so
while versions are mixed on one table a release from the older one is not bound
to an attempt. Deploy every Worker that shares a claims table before relying on
it.

| Claim-store failure | Status | Code | Retry |
|---|---|---|---|
| Store fault, missing `CLAIMS`, invalid txid shape, or a label the take refuses (`payment_prefix_gate_hold`: a control character, `#`; `payment_prefix_gate` with `Closed`: a control character, or one ending in `#` and 32 lowercase hex characters); stock store fault | 503 | `ERR_PAYMENT_UNAVAILABLE` | `retryable: true`, `Retry-After: 5`; same payment, quote and prefix kept |

No refusal body includes either transaction's txid. Every release retains the
binding. `claim_payment_nonce` / `release_payment_nonce` and
`D1ClaimStore` are only for idempotency keys, such as refund-once keys.

For existing tables, run `PAYMENT_CLAIMS_MIGRATION` ONCE before deploying 0.7.0:

```sql
ALTER TABLE payment_claims ADD COLUMN txid TEXT;
ALTER TABLE payment_claims ADD COLUMN released INTEGER NOT NULL DEFAULT 0;
```

New tables use `PAYMENT_CLAIMS_SCHEMA`. Never expire payment-prefix rows.
`KvPrefixStore(&session_storage)` keeps the legacy key namespace and legacy `1`
records closed. A payment-prefix claim must be one indivisible step against the
backend: a compare-and-set, an upsert under a unique key read back in the same
transaction, or a single-threaded actor. KV has no compare-and-swap: a
`KvPrefixStore` claim is a read of the prefix's key, then a write of the txid,
and a write at one edge reaches the others after about 60 seconds.
`D1PrefixStore` (feature `d1-claims`) is the store whose claim is one statement.
A DO auth backend does not change the payment backend; select D1 separately.

```toml
bsv-middleware-cloudflare = { version = "0.9.0", features = ["d1-claims"] }
```

## Session storage backends

- **KV (default)** - `process_auth(req, &env, &options)`: sessions and the per-request nonce replay guard in the `AUTH_SESSIONS` KV namespace (a read, and a read + write, per authenticated request). The KV store takes one of uses of one nonce that arrive apart: it holds a nonce by the record its first use writes, which every location reads within about 60 seconds and which lasts `session_ttl_seconds`. A route that must serve a request once takes the Durable Object store, or holds its own key for the action.
- **Durable Objects (0.3.3, opt-in)** - `process_auth_do(req, &env, &options, "AUTH_SESSION_STORE")`: one `AuthSessionStore` object per session nonce holds the session record and the consumed nonces, so a request costs one same-colo object round trip, once its signature verifies, and no KV write. In that one call the object finds the session, holds it to the request's identity and uses the nonce, with nothing between: the Durable Object store takes exactly one of any uses of one nonce, however they arrive, over the 1,024 nonces a session's object remembers. The object's cell is bounded at 120 KiB; KV stays the cold path (the identity → session index written at the handshake, a KV-minted session taken into its object on first sight, for the rest of its own life). Payment prefixes have their own store. Bind the class and add a migration:

```toml
[[durable_objects.bindings]]
name = "AUTH_SESSION_STORE"
class_name = "AuthSessionStore"

[[migrations]]
tag = "vN-auth-session-store"
new_classes = ["AuthSessionStore"]
```

and export the class from the worker crate: `pub use bsv_middleware_cloudflare::AuthSessionStore;`. Any other store implements `SessionStorage` and goes through `process_auth_with_storage`.

## Releases

Tags `core-v*` and `v*` publish `bsv-middleware-core` and `bsv-middleware-cloudflare` through crates.io trusted publishing (`.github/workflows/release.yml`); the trusted-publishing entries exist on crates.io for both crates (verified 2026-10-10: both tag shapes authenticate). Releases go out by the tags, `core-v*` first, then `v*` once the core version is on crates.io (the adapter's package step resolves the core from crates.io alone).

## Lint

Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, and `cargo clippy -p bsv-middleware-cloudflare --target wasm32-unknown-unknown --all-features -- -D warnings`.
Build docs with `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps`.
Install `cargo-deny` with `cargo install cargo-deny --locked --version 0.19.0`, then run `cargo deny --manifest-path core/Cargo.toml check` and `cargo deny --manifest-path Cargo.toml check`.
`tools/ci/secrets_scan.sh origin/main` scans tracked files and the branch and working diffs for the estate's secret shapes, reporting paths only. Public test keys require a reviewed digest exception only if a shape matches; none are currently excluded.
The six existing CI contexts stay required. After merge, the captain adds `deny` and `secrets` to main's required contexts.
