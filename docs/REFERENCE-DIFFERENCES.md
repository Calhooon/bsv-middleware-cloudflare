# Where the payment door answers otherwise than the reference

The reference is bsv-blockchain/ts-stack at commit `57c5f130`, its payment middleware
`packages/middleware/payment-express-middleware/src/index.ts` (cited below as `index.ts:line`) and
its `multipartPayment.ts`. "This door" is the stock payment door of `bsv-middleware-cloudflare`
(`process_payment_with_storage` and its twins: `_signed`, `_and_body`, `_signed_and_body`), unless a
row names the verifying doors (`verify_brc29_payment*`). Each row is a place where this door
knowingly answers a situation with another status or code than the reference, or does another thing
with the payment. A row states what each side does; it does not rank them.

Every other answer of the stock door has the reference's status and code: auth that did not run (500
`ERR_SERVER_MISCONFIGURED`), no payment (402 `ERR_PAYMENT_REQUIRED` with the four
`x-bsv-payment-*` headers; the door's only 402), a challenge that cannot be made (503 `ERR_PAYMENT_UNAVAILABLE`), a
payment that is not a JSON object of three members in canonical base64 (400 `ERR_MALFORMED_PAYMENT`), a
derivation prefix this server did not issue (400 `ERR_INVALID_DERIVATION_PREFIX`), a payment that is not an Atomic BEEF
(400 `ERR_INVALID_PAYMENT`, before the prefix is claimed or the wallet called), output 0 below
the price (400 `ERR_INVALID_PAYMENT`), the same payment presented again (409 `ERR_PAYMENT_REPLAYED`, before the
wallet), a wallet result that is not newly accepted (`accepted` not `true`, or `isMerge` present and not `false`: 409
`ERR_PAYMENT_REPLAYED`, never a new challenge), a fault of the store that records payments (503
`ERR_PAYMENT_UNAVAILABLE`), a wallet that throws (400 `ERR_PAYMENT_FAILED`), a fault of the server's own (500
`ERR_PAYMENT_INTERNAL`), and the paid header
`x-bsv-payment-satoshis-paid`. As the reference's door does, this door hands the wallet the transaction an Atomic BEEF
declares and its own dependency closure alone (`toBinaryAtomic`, `index.ts:114-118`; here bsv-rs's
`Beef::to_binary_atomic`).

Beside the reference's members, some bodies carry the door's own: the 409 of a wallet result that is not newly accepted
names the payment's `txid` and `derivationPrefix`, what a payer or a host needs to settle that payment by hand. Every
503 this door gives is meant to be retried and carries `retryable: true` and `Retry-After: 5` (the reference's 503 body
carries neither), signed where the door signs its answers: a fault of the store that records payments and a root the
header service could not check (retry the same payment), a challenge that cannot be made (send the request again).

The door and the verifier are two things. The door answers HTTP and takes a payment only as Atomic BEEF. The verifier
a host may call itself (`verify_brc29_payment` and its stream and source forms, `verify_brc29_payment_output`, the core's
`verify_payment_output` and `payment_subject_txid`: the functions the 22 conformance vectors run) also reads a BEEF with
no Atomic prefix, by bsv-rs's rule for the transaction written last, and answers it with its own classes.

## The stock door

| situation | the reference | this door | why this door answers so |
|---|---|---|---|
| A derivation prefix presented with another transaction than the one it first carried | No record per prefix: the new transaction goes to the wallet and, newly accepted, is served (`index.ts:458-494`) | 400 `ERR_INVALID_DERIVATION_PREFIX` before the wallet is called; a prefix binds the first transaction that claims it and pays once | This door records each prefix with its first transaction before it calls the wallet. |
| The same payment presented again | 409 `ERR_PAYMENT_REPLAYED` from the wallet's answer or the replay store, after the wallet is called (`index.ts:306-308`, `:333-335`) | 409 `ERR_PAYMENT_REPLAYED` before the wallet is called | The same status and code; this door's record of the prefix answers it first. |
| A payment longer than the door reads | Header: no limit of the middleware's own (`index.ts:78-79`). Multipart part: 413 `ERR_MALFORMED_PAYMENT` past `maxPaymentBytes`, 4 MiB by default (`index.ts:265-274`, `:368`) | 413 `ERR_PAYMENT_SIZE`, "not judged", past `DEFAULT_PAYMENT_BYTES_LIMIT` (614,400 bytes) of transaction, header or part alike; nothing claimed, the quote kept | This door reads at most its figure of a payment and says so in its own code. |
| A payment sent in a multipart body to a door built for it | Read only when the middleware is built with `enableMultipart` (default `false`, `index.ts:366`) and auth reports that the client supports multipart (`index.ts:408`); the 402 names `header,multipart` only then (`index.ts:202`) | The `_and_body` entry points always read it and always name `header,multipart`; the entry points given the request alone never read it and name `header` | This door names exactly the transports the entry point a host calls reads. |
| A payment in the `x-bsv-payment` header on a request whose own body is multipart | 400 `ERR_MALFORMED_PAYMENT` at a door that reads multipart ("exactly one payment source", `index.ts:245-253`) | The header's payment is read, the request's multipart handed to the host as it came; a payment both in the header and in a multipart part is 400 `ERR_MALFORMED_PAYMENT` | A client that sends every payment in the header pays a multipart request this way. |
| Output 0 not locked to this server's BRC-29 derived key | Not judged by the middleware: the wallet judges it at `internalizeAction` | 400 `ERR_INVALID_PAYMENT` before the wallet, the quote kept | The storage server this door calls checks neither the amount nor the script. |

## The verifying doors (`verify_brc29_payment*`)

The reference's payment middleware runs no script and checks no proof; it hands the payment to its
wallet. These rows are answers of this crate's verifying doors that the reference's middleware has
no counterpart for.

| situation | the reference | this door | why this door answers so |
|---|---|---|---|
| A script the verifier declines memory for under the host's memory bound | None | 422 `ERR_PAYMENT_MEMORY`, "not judged" | The memory bound is this host's, not a rule of the chain. |
| A script the verifier declines work for under the host's work bound (when the host names one) | None | 422 `ERR_PAYMENT_WORK`, "not judged" | The work bound is this host's, not a rule of the chain. |
| A proof whose root the header service could not check | None (no proof is checked) | 503 `ERR_HEADER_SERVICE_UNAVAILABLE`, the quote kept | Nothing is served on an unchecked root. |
