# The single-use stores' conformance kit on workerd's D1

One test Worker (`src/lib.rs`) exposes `bsv_middleware_core::store::conformance`
over HTTP against the adapter's `D1PrefixStore` and `D1ClaimStore` on a local D1
binding; `run.mjs` drives it in Miniflare (no port left open, no deploy):
the kit's laws in the isolate (every N from 2 to 33, under every schedule, the
release laws included), a read-await-write store on the same D1 failing both
concurrent prefix laws at every N, and N = 2, 8, 32 simultaneous requests per
law.

It also runs, in the isolate, the core's payment kit and the checks of the
memory a script's run is allowed by default (`core/tests/support/script_memory.rs`,
the ones `cargo test` runs natively), and the payments over a coin made before
Genesis (`core/tests/support/before_genesis.rs`).

    cargo install --locked worker-build@0.8.4   # once
    worker-build --release                      # in this directory; writes build/
    npm ci && node run.mjs                      # exits nonzero on any failed law

## The reference's own client against the doors

`door/` is a second test Worker: this crate's auth door and stock payment door
(100 satoshis a request), or, by its `ROLE` binding, a stub wallet storage
server the door reaches through its outbound service. `reference-client.mjs`
drives it in Miniflare with the reference's own client, `AuthFetch` of
`@bsv/sdk` 4.2.0 (the version of bsv-blockchain/ts-stack 57c5f130), and a
wallet that signs and holds no coins. It checks the handshake (with a 32-byte
and a 48-byte client nonce), the 402 and its four headers, a paid request by
header and by multipart (a payment over 8,192 bytes), a payment that is not
Atomic BEEF, a payment presented twice, a multipart request with no payment
part, a wallet that does not accept, a wallet that answers a merge on a fresh
claim, a payment presented again after a wallet error with the wallet
answering a merge (served on the D1 claim store, `D1PrefixStore` under the
`/d1/` routes; 409 on KV), a wallet that throws (the door's own sentence, not
the wallet's text), the payment store down and a payment past the door's
figure, each held to the reference's status and code, and counts the
wallet's payments: one per request, whatever the door answers.

    (cd door && worker-build --release)   # writes door/build/
    npm ci && node reference-client.mjs   # exits nonzero on any failed check

The door runs twice there, its sessions in KV and in the Durable Object store:
the shape of a request's and a handshake's nonces, the order of the signature
the nonce, one request sent many times at once (served once over the Durable
Object store), and the byte bound of a session's cell are asked of each door
that holds them.

## A header service bound as a Worker

`header-service.mjs` drives the same `door/` build: a door that verifies a
payment with `HostHeaderService`, once with a second Worker bound as `HEADERS`
and once with no binding, a stub header service behind the binding and another
behind the URL. For each answer the stub gives (a header, another root, not
found, an error, a malformed body, a throw, no answer, a body that never ends, a
body past the door's bound, 400, 404, 429, 500, 503) the bound
door asks the binding and never the URL, the unbound door asks the URL, and
the two ask the same paths and answer alike; with neither, nothing is served.
The byte source's check takes the same payment through the bound service.
A payment proven at 300 and at 1,001 heights is asked in calls of at most a
thousand heights where the stub has the route for many, and a payment proven
at 300 heights is read one height at a time where it has not; the calls are
counted by route.

    node header-service.mjs               # exits nonzero on any failed check
