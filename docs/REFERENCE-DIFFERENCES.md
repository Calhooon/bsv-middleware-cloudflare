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
`x-bsv-payment-*` headers), a payment that is not a JSON object (400 `ERR_MALFORMED_PAYMENT`), a
derivation prefix this server did not issue (400 `ERR_INVALID_DERIVATION_PREFIX`), a payment that is not an Atomic BEEF
(400 `ERR_INVALID_PAYMENT`, before the prefix is claimed or the wallet called), output 0 below
the price (400 `ERR_INVALID_PAYMENT`), a fault of the store that records payments (503
`ERR_PAYMENT_UNAVAILABLE`), a wallet that throws (400 `ERR_PAYMENT_FAILED`), and the paid header
`x-bsv-payment-satoshis-paid`. As the reference's door does, this door hands the wallet the transaction an Atomic BEEF
declares and its own dependency closure alone (`toBinaryAtomic`, `index.ts:114-118`; here bsv-rs's
`Beef::to_binary_atomic`).

The door and the verifier are two things. The door answers HTTP and takes a payment only as Atomic BEEF. The verifier
a host may call itself (`verify_brc29_payment` and its stream and source forms, `verify_brc29_payment_output`, the core's
`verify_payment_output` and `payment_subject_txid`: the functions the 22 conformance vectors run) also reads a BEEF with
no Atomic prefix, by bsv-rs's rule for the transaction written last, and answers it with its own classes.

## The stock door

| situation | the reference | this door | why this door answers so |
|---|---|---|---|
| A derivation prefix presented a second time: with the same transaction, or with another | No record per prefix; a transaction id claimed twice is 409 `ERR_PAYMENT_REPLAYED` after the wallet (`index.ts:333-335`) | 400 `ERR_INVALID_DERIVATION_PREFIX` before the wallet is called; a prefix binds the first transaction that claims it and pays once | This door records each prefix with its first transaction before it calls the wallet. |
| The wallet answers without accepting the payment as new (`accepted` not `true`, or `isMerge` true) | 409 `ERR_PAYMENT_REPLAYED` (`index.ts:306-308`) | `accepted` not `true`: 402 `ERR_PAYMENT_FAILED` carrying a fresh challenge; `isMerge` is not read | This door reads `accepted` alone and answers a payment the wallet did not take with a new quote. |
| A challenge that cannot be made (the derivation prefix cannot be created) | 503 `ERR_PAYMENT_UNAVAILABLE` (`index.ts:210-213`) | The entry point returns the error to the host, which answers it by its own mapping (this crate's `AuthCloudflareError` maps to 500) | This door hands a fault of its own key to the host. |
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
