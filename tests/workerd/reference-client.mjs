// The reference's own client against this repository's doors, fully local.
//
// Miniflare runs the door test Worker (door/src/lib.rs) twice: as the door
// (this crate's auth door and stock payment door, 100 satoshis a request)
// and as a stub wallet storage server the door reaches through its outbound
// service. The client is the reference's `AuthFetch` (@bsv/sdk at the
// version of bsv-blockchain/ts-stack 57c5f130), with a wallet that signs as
// a BRC-100 wallet does and holds no coins: its `createAction` writes an
// Atomic BEEF paying what the client asks over a made-up proven parent. No
// part of this needs real coins or a live wallet; nothing leaves this
// process; Miniflare is disposed on every exit path.
//
// Each answer is held to the status and code the reference's own payment
// middleware gives in the same situation
// (packages/middleware/payment-express-middleware/src/index.ts at 57c5f130,
// cited below as index.ts:line), and the wallet's payments are counted: no
// answer to a presented payment makes the client pay a second time.
//
//   (cd door && worker-build --release)   (worker-build 0.8.4; writes door/build/)
//   npm ci && node reference-client.mjs
import { resolve, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { randomBytes } from 'node:crypto'
import assert from 'node:assert/strict'
import {
  AuthFetch,
  LockingScript,
  MerklePath,
  P2PKH,
  PrivateKey,
  ProtoWallet,
  PublicKey,
  Transaction,
  UnlockingScript,
  Utils,
} from '@bsv/sdk'

const { Miniflare } = await import(process.env.MINIFLARE_MODULE ?? 'miniflare')

const here = dirname(fileURLToPath(import.meta.url))
const DOOR = 'http://door.test'
const PRICE = 100
const WALLET_ERROR = 'The payment could not be accepted. Nothing was served. Present this same payment again, and do not pay a second time for it: the payment already sent is the host\'s to settle or return.'

/** An OP_RETURN output of `n` bytes: room to make a payment large. */
function padding (n) {
  const length = Buffer.alloc(4)
  length.writeUInt32LE(n)
  return LockingScript.fromHex('006a4e' + length.toString('hex') + '00'.repeat(n))
}

/**
 * A BRC-100 wallet that signs (ProtoWallet) and holds no coins: createAction
 * writes the transaction the client asks for over a made-up proven parent,
 * as Atomic BEEF; a sendWith call answers the broadcast as taken. It counts
 * the payments it makes (createAction with outputs) and the broadcasts.
 */
class CoinlessWallet extends ProtoWallet {
  constructor (padBytes = 0) {
    super(PrivateKey.fromRandom())
    this.padBytes = padBytes
    this.payments = 0
    this.broadcasts = 0
    this.made = []
  }

  async createAction (args) {
    if ((args.outputs ?? []).length === 0 && (args.options?.sendWith ?? []).length > 0) {
      this.broadcasts++
      return { sendWithResults: args.options.sendWith.map(txid => ({ txid, status: 'unproven' })) }
    }
    this.payments++
    const parent = new Transaction()
    parent.addOutput({
      lockingScript: new P2PKH().lock(PrivateKey.fromRandom().toAddress()),
      satoshis: 1_000_000
    })
    parent.merklePath = new MerklePath(900_000, [[{ offset: 0, hash: parent.id('hex'), txid: true }]])
    const tx = new Transaction()
    tx.addInput({
      sourceTransaction: parent,
      sourceOutputIndex: 0,
      unlockingScript: UnlockingScript.fromHex('00'),
      sequence: 0xffffffff
    })
    for (const output of args.outputs) {
      tx.addOutput({ lockingScript: LockingScript.fromHex(output.lockingScript), satoshis: output.satoshis })
    }
    if (this.padBytes > 0) tx.addOutput({ lockingScript: padding(this.padBytes), satoshis: 0 })
    const atomic = tx.toAtomicBEEF()
    const instructions = JSON.parse(args.outputs[0].customInstructions ?? '{}')
    this.made.push({ tx, atomic, ...instructions })
    return { txid: tx.id('hex'), tx: atomic }
  }

  async abortAction () {
    return { aborted: true }
  }
}

const mf = new Miniflare({
  workers: ['door', 'storage', 'door-do'].map(name => ({ name, role: name.split('-')[0] })).map(({ name, role }) => ({
    name,
    modules: true,
    scriptPath: resolve(here, 'door/build/worker/shim.mjs'),
    modulesRules: [
      { type: 'ESModule', include: ['**/*.js', '**/*.mjs'] },
      { type: 'CompiledWasm', include: ['**/*.wasm'] }
    ],
    compatibilityDate: '2024-01-01',
    bindings: { ROLE: role, SESSIONS: name === 'door-do' ? 'durable-object' : 'kv' },
    ...(name === 'door-do' ? { durableObjects: { AUTH_SESSION_STORE: 'AuthSessionStore' } } : {}),
    kvNamespaces: role === 'door'
      ? { AUTH_SESSIONS: `${name}-sessions`, PREFIXES: 'door-prefixes' }
      : { AUTH_SESSIONS: 'storage-sessions' },
    ...(role === 'door' ? { d1Databases: { CLAIMS: 'door-claims' } } : {}),
    ...(role === 'door' ? { outboundService: 'storage' } : {})
  }))
})

/** What the client sent (its content type) and the HTTP answer's headers,
 * request by request: a header outside BRC-104's signed set (Retry-After)
 * is read on the HTTP answer, where an HTTP client reads it. */
const sent = []
const fetchClient = async (url, init = {}) => {
  const headers = new Headers(init.headers ?? {})
  const response = await mf.dispatchFetch(String(url), init)
  sent.push({ url: String(url), contentType: headers.get('content-type'), answer: response.headers })
  return response
}

const client = wallet => new AuthFetch(wallet, undefined, undefined, undefined, {}, fetchClient)
const json = async response => JSON.parse(await response.text())
const lines = []
let failed = 0
const check = (name, fn) =>
  fn().then(
    detail => lines.push(`ok   ${name}${detail ? `: ${detail}` : ''}`),
    error => {
      failed++
      lines.push(`FAIL ${name}: ${String(error.message ?? error).split('\n').slice(0, 3).join(' ')}`)
    }
  )

/** The door's 402 to an unpaid request, read by the client without paying. */
async function challenge (wallet, path = '/paid') {
  const response = await client(wallet).fetch(`${DOOR}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ ask: 'a lighthouse' }),
    allowPayments: false
  })
  return response
}

/** A payment JSON for `prefix`, its transaction written by `write(tx)`. */
async function paymentFor (wallet, response, write) {
  const prefix = response.headers.get('x-bsv-payment-derivation-prefix')
  const server = response.headers.get('x-bsv-auth-identity-key')
  const suffix = Utils.toBase64(Array.from(randomBytes(32)))
  const { publicKey } = await wallet.getPublicKey({
    protocolID: [2, '3241645161d8'],
    keyID: `${prefix} ${suffix}`,
    counterparty: server
  })
  const made = await wallet.createAction({
    description: 'a hand-made payment',
    outputs: [{
      satoshis: PRICE,
      lockingScript: new P2PKH().lock(PublicKey.fromString(publicKey).toAddress()).toHex(),
      outputDescription: 'payment'
    }]
  })
  const tx = wallet.made.at(-1).tx
  return JSON.stringify({ derivationPrefix: prefix, derivationSuffix: suffix, transaction: Utils.toBase64(write(tx, made)) })
}

/** The wallet's first payment again, by header, at `path`. */
async function presentAgain (wallet, path) {
  const made = wallet.made[0]
  const payment = JSON.stringify({
    derivationPrefix: made.derivationPrefix,
    derivationSuffix: made.derivationSuffix,
    transaction: Utils.toBase64(made.atomic)
  })
  return await client(wallet).fetch(`${DOOR}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-bsv-payment': payment },
    body: JSON.stringify({ ask: 'a lighthouse' })
  })
}

/** The 409 of a payment the wallet did not take as new names it whole. */
function assertNamedWhole (body, wallet) {
  const made = wallet.made[0]
  assert.equal(body.code, 'ERR_PAYMENT_REPLAYED')
  assert.equal(body.txid, made.tx.id('hex'))
  assert.equal(body.derivationPrefix, made.derivationPrefix)
  assert.equal(body.derivationSuffix, made.derivationSuffix)
  assert.match(body.senderIdentityKey, /^0[23][0-9a-f]{64}$/)
}

async function paidRequest (wallet, path, body = { ask: 'a lighthouse' }) {
  return await client(wallet).fetch(`${DOOR}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body)
  })
}

try {
  // The handshake and the 402 with its four headers (index.ts:196-209).
  await check('handshake and 402: ERR_PAYMENT_REQUIRED, the four headers, signed', async () => {
    const wallet = new CoinlessWallet()
    const response = await challenge(wallet)
    assert.equal(response.status, 402)
    assert.equal((await json(response)).code, 'ERR_PAYMENT_REQUIRED')
    assert.equal(response.headers.get('x-bsv-payment-version'), '1.0')
    assert.equal(response.headers.get('x-bsv-payment-satoshis-required'), String(PRICE))
    assert.match(response.headers.get('x-bsv-payment-derivation-prefix'), /^[A-Za-z0-9+/]{64}$/)
    assert.equal(response.headers.get('x-bsv-payment-transports'), 'header,multipart')
    assert.match(response.headers.get('x-bsv-auth-identity-key'), /^0[23][0-9a-f]{64}$/)
    assert.equal(wallet.payments, 0)
    return 'transports header,multipart'
  })

  // A paid request by header (index.ts:344-347).
  await check('paid by header: 200, x-bsv-payment-satoshis-paid, one payment', async () => {
    const wallet = new CoinlessWallet()
    const response = await paidRequest(wallet, '/paid')
    assert.equal(response.status, 200, await response.clone().text())
    assert.equal(response.headers.get('x-bsv-payment-satoshis-paid'), String(PRICE))
    const body = await json(response)
    assert.equal(body.paid, PRICE)
    assert.equal(body.body, JSON.stringify({ ask: 'a lighthouse' }))
    assert.equal(sent.at(-1).contentType, 'application/json')
    assert.equal(wallet.payments, 1)
    assert.equal(wallet.broadcasts, 1)
    return `payment of ${wallet.made[0].atomic.length} bytes`
  })

  // A paid request by multipart: a payment over 8,192 bytes of JSON goes as
  // the reference's client writes it, the content type signed whole.
  await check('paid by multipart, a payment over 8,192 bytes: 200, one payment', async () => {
    const wallet = new CoinlessWallet(20_000)
    const response = await paidRequest(wallet, '/paid')
    assert.equal(response.status, 200, await response.clone().text())
    const body = await json(response)
    assert.equal(body.paid, PRICE)
    assert.equal(body.body, JSON.stringify({ ask: 'a lighthouse' }))
    assert.equal(body.contentType, 'application/json')
    assert.match(sent.at(-1).contentType, /^multipart\/form-data; boundary=/)
    assert.ok(wallet.made[0].atomic.length > 8_192)
    assert.equal(wallet.payments, 1)
    return `payment of ${wallet.made[0].atomic.length} bytes`
  })

  // The same payment presented again: the reference's 409 ERR_PAYMENT_REPLAYED
  // (index.ts:333-335), before the wallet.
  await check('a payment presented twice: 409 ERR_PAYMENT_REPLAYED', async () => {
    const wallet = new CoinlessWallet()
    const first = await paidRequest(wallet, '/paid')
    assert.equal(first.status, 200)
    const made = wallet.made[0]
    const payment = JSON.stringify({
      derivationPrefix: made.derivationPrefix,
      derivationSuffix: made.derivationSuffix,
      transaction: Utils.toBase64(made.atomic)
    })
    const again = await client(wallet).fetch(`${DOOR}/paid`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-bsv-payment': payment },
      body: JSON.stringify({ ask: 'a lighthouse' })
    })
    assert.equal(again.status, 409)
    assert.equal((await json(again)).code, 'ERR_PAYMENT_REPLAYED')
    assert.equal(wallet.payments, 1)
  })

  // A payment that is not Atomic BEEF: the reference's 400 ERR_INVALID_PAYMENT
  // (index.ts:111-113, :479-487), before the prefix is claimed or the wallet called.
  await check('a payment that is not Atomic BEEF: 400 ERR_INVALID_PAYMENT', async () => {
    const wallet = new CoinlessWallet()
    const quote = await challenge(wallet)
    const payment = await paymentFor(wallet, quote, tx => tx.toBEEF())
    const response = await client(wallet).fetch(`${DOOR}/paid`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-bsv-payment': payment },
      body: JSON.stringify({ ask: 'a lighthouse' })
    })
    assert.equal(response.status, 400)
    const body = await json(response)
    assert.equal(body.code, 'ERR_INVALID_PAYMENT')
    assert.match(body.description, /Atomic BEEF/)
    // The same payment as Atomic BEEF is then served under the same prefix.
    const atomic = JSON.stringify({ ...JSON.parse(payment), transaction: Utils.toBase64(wallet.made.at(-1).atomic) })
    const paid = await client(wallet).fetch(`${DOOR}/paid`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-bsv-payment': atomic },
      body: JSON.stringify({ ask: 'a lighthouse' })
    })
    assert.equal(paid.status, 200, await paid.clone().text())
  })

  // A multipart request with no payment part is no payment
  // (multipartPayment.ts:117-147, index.ts:266): the 402.
  await check('a multipart request with no payment part: 402', async () => {
    const wallet = new CoinlessWallet()
    for (const body of [
      '--b0undary--\r\n',
      '--b0undary\r\nContent-Disposition: form-data; name="body"\r\nContent-Type: text/plain\r\n\r\nhi\r\n--b0undary--\r\n'
    ]) {
      const response = await client(wallet).fetch(`${DOOR}/paid`, {
        method: 'POST',
        headers: { 'content-type': 'multipart/form-data; boundary=b0undary' },
        body,
        allowPayments: false
      })
      assert.equal(response.status, 402)
      assert.equal((await json(response)).code, 'ERR_PAYMENT_REQUIRED')
    }
    assert.equal(wallet.payments, 0)
  })

  // The 402 of a door that reads both forms names both: the reference's
  // sentence (index.ts:208), then the multipart form and its two parts.
  await check('the 402 names the header and the multipart form', async () => {
    const response = await challenge(new CoinlessWallet())
    assert.equal(response.status, 402)
    const { description } = await json(response)
    assert.match(description, /^A BSV payment is required\. Provide the X-BSV-Payment header/)
    for (const named of ['multipart/form-data', 'x-bsv-payment', 'body']) {
      assert.ok(description.includes(named), `${description} names ${named}`)
    }
  })

  // A multipart request whose boundary is changed on the way, after the
  // client signed its content type whole: the door refuses the signature
  // as the reference's server refuses one, 401 and unsigned (the body
  // {"status":"error","code":"ERR_INVALID_AUTH","description":"Invalid message signature"}),
  // and the client meets it as it meets the reference's own unsigned 401.
  await check('a multipart boundary changed after signing: 401 ERR_INVALID_AUTH, unsigned', async () => {
    const wallet = new CoinlessWallet()
    const answers = []
    const changing = async (url, init = {}) => {
      const headers = new Headers(init.headers ?? {})
      const type = headers.get('content-type') ?? ''
      if (type.startsWith('multipart/form-data')) {
        headers.set('content-type', type.replace('boundary=b0undary', 'boundary=Changed'))
        const answer = await mf.dispatchFetch(String(url), { ...init, headers })
        answers.push({
          status: answer.status,
          signature: answer.headers.get('x-bsv-auth-signature'),
          body: await answer.clone().text()
        })
        return answer
      }
      return await mf.dispatchFetch(String(url), init)
    }
    const changed = new AuthFetch(wallet, undefined, undefined, undefined, {}, changing)
    let outcome
    try {
      const response = await changed.fetch(`${DOOR}/paid`, {
        method: 'POST',
        headers: { 'content-type': 'multipart/form-data; boundary=b0undary' },
        body: '--b0undary\r\nContent-Disposition: form-data; name="a"\r\n\r\n1\r\n--b0undary--\r\n',
        allowPayments: false
      })
      outcome = `answered ${response.status}`
    } catch (error) {
      outcome = `threw: ${error.message}`
    }
    console.log(`     the client: ${outcome}; general requests sent: ${answers.length}`)
    for (const answer of answers) {
      assert.equal(answer.status, 401)
      assert.equal(answer.signature, null, 'the refusal is unsigned')
      assert.equal(
        answer.body,
        '{"status":"error","code":"ERR_INVALID_AUTH","description":"Invalid message signature"}'
      )
    }
    // The reference's client reads an unsigned 401 by its status and its
    // missing auth headers alone: it throws, having sent the request once.
    assert.match(outcome, /^threw: Received HTTP 401 Unauthorized from .* without valid BSV authentication/)
    assert.equal(answers.length, 1)
    assert.equal(wallet.payments, 0)
  })

  // The wallet does not take the payment as new: the reference's 409
  // ERR_PAYMENT_REPLAYED (index.ts:306-308), never a fresh 402; the body names
  // the txid and the prefix. One payment.
  await check('a wallet that does not accept: 409, never a fresh 402, one payment', async () => {
    const wallet = new CoinlessWallet()
    const response = await paidRequest(wallet, '/paid-not-accepted')
    assert.equal(response.status, 409)
    assertNamedWhole(await json(response), wallet)
    assert.equal(response.headers.get('x-bsv-payment-derivation-prefix'), null)
    assert.equal(wallet.payments, 1)
  })

  // The wallet already holds the transaction (accepted, isMerge) on a fresh
  // claim: the reference's 409 (index.ts:166-175, :306-308), the payment named
  // whole. One payment.
  await check('a wallet merge on a fresh claim: 409, the payment named whole, one payment', async () => {
    const wallet = new CoinlessWallet()
    const response = await paidRequest(wallet, '/paid-merge')
    assert.equal(response.status, 409)
    assertNamedWhole(await json(response), wallet)
    assert.equal(wallet.payments, 1)
  })

  // A payment whose attempt at this door ended in a wallet error, presented
  // again, the wallet answering a merge: served where the claim store re-takes
  // the released attempt exactly (D1), once; a later presentation is 409.
  await check('a retry after a wallet error, D1, the wallet merging: served once, one payment', async () => {
    const wallet = new CoinlessWallet()
    const first = await paidRequest(wallet, '/d1/paid-wallet-error')
    assert.equal(first.status, 400)
    assert.equal((await json(first)).description, WALLET_ERROR)
    const retry = await presentAgain(wallet, '/d1/paid-merge')
    assert.equal(retry.status, 200, await retry.clone().text())
    assert.equal((await json(retry)).paid, PRICE)
    const again = await presentAgain(wallet, '/d1/paid-merge')
    assert.equal(again.status, 409)
    assert.equal((await json(again)).code, 'ERR_PAYMENT_REPLAYED')
    assert.equal(wallet.payments, 1)
  })

  // The same on KV, whose re-take is not exclusive: the reference's 409.
  await check('a retry after a wallet error, KV, the wallet merging: 409, one payment', async () => {
    const wallet = new CoinlessWallet()
    const first = await paidRequest(wallet, '/paid-wallet-error')
    assert.equal(first.status, 400)
    const retry = await presentAgain(wallet, '/paid-merge')
    assert.equal(retry.status, 409)
    assertNamedWhole(await json(retry), wallet)
    assert.equal(wallet.payments, 1)
  })

  // The wallet throws: the reference's 400 ERR_PAYMENT_FAILED (index.ts:348-350).
  await check('a wallet that throws: 400 ERR_PAYMENT_FAILED, one payment', async () => {
    const wallet = new CoinlessWallet()
    const response = await paidRequest(wallet, '/paid-wallet-error')
    assert.equal(response.status, 400)
    const body = await json(response)
    assert.equal(body.code, 'ERR_PAYMENT_FAILED')
    assert.equal(body.description, WALLET_ERROR)
    assert.ok(!JSON.stringify(body).includes('stub storage'), JSON.stringify(body))
    assert.equal(wallet.payments, 1)
  })

  // The store that records payments is down: the reference's 503
  // ERR_PAYMENT_UNAVAILABLE (index.ts:323-331), with retryable and Retry-After.
  await check('the payment store down: 503 ERR_PAYMENT_UNAVAILABLE, retryable, one payment', async () => {
    const wallet = new CoinlessWallet()
    const response = await paidRequest(wallet, '/paid-store-down')
    assert.equal(response.status, 503)
    const body = await json(response)
    assert.equal(body.code, 'ERR_PAYMENT_UNAVAILABLE')
    assert.equal(body.retryable, true)
    assert.equal(sent.at(-1).answer.get('retry-after'), '5')
    assert.equal(wallet.payments, 1)
  })

  // A payment past the door's figure, by multipart: 413, the door's own code
  // (ERR_PAYMENT_SIZE; the reference's multipart 413 is ERR_MALFORMED_PAYMENT,
  // index.ts:267-274). The reference's client stops on a 413. One payment.
  await check('a payment past the door\'s figure: 413 ERR_PAYMENT_SIZE, one payment', async () => {
    const wallet = new CoinlessWallet(620_000)
    let refused
    try {
      const response = await paidRequest(wallet, '/paid')
      refused = { status: response.status, code: (await json(response)).code }
    } catch (error) {
      refused = { status: error.httpStatus, code: error.code }
    }
    assert.deepEqual(refused, { status: 413, code: 'ERR_PAYMENT_SIZE' })
    assert.equal(wallet.payments, 1)
  })

  // The handshake takes a 32-byte client session nonce, as clients in use
  // send it, and the canonical 48-byte form.
  await check('handshake with a 32-byte and a 48-byte client nonce', async () => {
    for (const length of [32, 48]) {
      const nonce = Utils.toBase64(Array.from(randomBytes(length)))
      const response = await mf.dispatchFetch(`${DOOR}/.well-known/auth`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          version: '0.1',
          messageType: 'initialRequest',
          identityKey: PrivateKey.fromRandom().toPublicKey().toString(),
          initialNonce: nonce,
          requestedCertificates: { certifiers: [], types: {} }
        })
      })
      assert.equal(response.status, 200, `${length}: ${await response.clone().text()}`)
      assert.equal((await json(response)).yourNonce, nonce)
    }
  })

  // The two doors: sessions in KV, and in the Durable Object store.
  const DOORS = ['door', 'door-do']
  const askDoor = async (door, url, init) => await (await mf.getWorker(door)).fetch(String(url), init)
  const refusedAs = async (response, status, code) => {
    const text = await response.text()
    assert.equal(response.status, status, text)
    assert.equal(JSON.parse(text).code, code)
    return JSON.parse(text)
  }
  /** The reference client's own general request at `door`, as it left the client: never sent. */
  const generalRequest = async door => {
    let general
    const holding = async (url, init = {}) => {
      if (String(url).endsWith('/.well-known/auth')) return await askDoor(door, url, init)
      general = { url: String(url), init }
      throw new Error('held')
    }
    await assert.rejects(new AuthFetch(new CoinlessWallet(), undefined, undefined, undefined, {}, holding).fetch(`${DOOR}/paid`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ ask: 'a lighthouse' }),
      allowPayments: false
    }))
    assert.ok(general, 'the client wrote its request')
    return (changed = {}) => {
      const headers = new Headers(general.init.headers)
      for (const [name, value] of Object.entries(changed)) headers.set(name, value)
      return [door, general.url, { ...general.init, headers: Object.fromEntries(headers) }]
    }
  }
  const nonceOf = bytes => Utils.toBase64(Array.from(randomBytes(bytes)))
  const NOT_NONCES = [nonceOf(65), 'not base64!']

  // The nonces a request carries: base64 of at most 64 bytes, or the caller's
  // 400 ERR_AUTH_MALFORMED (the reference's code and status, auth-express-
  // middleware/src/index.ts:926-937 at 57c5f130). The request is then served
  // with the nonces its client wrote.
  await check('a nonce over-long or not base64: 400 ERR_AUTH_MALFORMED; the request as written: served', async () => {
    for (const door of DOORS) {
      const request = await generalRequest(door)
      for (const name of ['x-bsv-auth-nonce', 'x-bsv-auth-your-nonce']) {
        for (const nonce of NOT_NONCES) {
          const body = await refusedAs(await askDoor(...request({ [name]: nonce })), 400, 'ERR_AUTH_MALFORMED')
          assert.ok(body.description.includes(name), body.description)
        }
      }
      await refusedAs(await askDoor(...request()), 402, 'ERR_PAYMENT_REQUIRED')
    }
  })

  await check('a handshake\'s nonce over-long or not base64, or its body over 1 MiB: 400 ERR_AUTH_MALFORMED, no session kept', async () => {
    for (const door of DOORS) {
      const kv = await mf.getKVNamespace('AUTH_SESSIONS', door)
      const kept = async () => (await kv.list()).keys.length
      const before = await kept()
      const handshake = async (initialNonce, more = {}) => await askDoor(door, `${DOOR}/.well-known/auth`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          version: '0.1',
          messageType: 'initialRequest',
          identityKey: PrivateKey.fromRandom().toPublicKey().toString(),
          initialNonce,
          requestedCertificates: { certifiers: [], types: {} },
          ...more
        })
      })
      for (const nonce of NOT_NONCES) await refusedAs(await handshake(nonce), 400, 'ERR_AUTH_MALFORMED')
      await refusedAs(await handshake(nonceOf(48), { padding: 'x'.repeat(1024 * 1024) }), 400, 'ERR_AUTH_MALFORMED')
      assert.equal(await kept(), before)
      const taken = await handshake(nonceOf(48))
      assert.equal(taken.status, 200, await taken.text())
      assert.ok(await kept() > before)
    }
  })

  // A request's nonce is used once its signature verifies (Peer.ts:1424-1435
  // at 57c5f130): a request refused at its signature leaves it unused.
  await check('a request refused at its signature leaves its nonce unused; a used nonce is refused', async () => {
    for (const door of DOORS) {
      const request = await generalRequest(door)
      const [, , { headers }] = request()
      const signature = headers['x-bsv-auth-signature']
      const other = signature.slice(0, -2) + (signature.endsWith('00') ? '01' : '00')
      await refusedAs(await askDoor(...request({ 'x-bsv-auth-signature': other })), 401, 'ERR_INVALID_AUTH')
      await refusedAs(await askDoor(...request()), 402, 'ERR_PAYMENT_REQUIRED')
      await refusedAs(await askDoor(...request()), 401, 'ERR_REPLAYED_REQUEST')
    }
  })

  // One request many times at once, over the store whose session and nonces
  // are one object's: the door serves it once. Then the object itself, asked
  // by many calls together at each route that uses a nonce.
  await check('one request sent many times at once, the Durable Object store: served once', async () => {
    const TOGETHER = 16
    const request = await generalRequest('door-do')
    const answers = await Promise.all(Array.from({ length: TOGETHER }, async () => {
      const response = await askDoor(...request())
      return `${response.status} ${JSON.parse(await response.text()).code}`
    }))
    const count = answer => answers.filter(given => given === answer).length
    assert.equal(count('402 ERR_PAYMENT_REQUIRED'), 1, answers.join(', '))
    assert.equal(count('401 ERR_REPLAYED_REQUEST'), TOGETHER - 1, answers.join(', '))
    const { headers } = request()[2]
    const objects = await mf.getDurableObjectNamespace('AUTH_SESSION_STORE', 'door-do')
    const cell = objects.get(objects.idFromName(headers['x-bsv-auth-your-nonce']))
    for (const path of ['/session-consume', '/consume']) {
      for (let round = 0; round < 8; round++) {
        const body = JSON.stringify({ nonce: nonceOf(32), ttl_seconds: 3600, identity: headers['x-bsv-auth-identity-key'] })
        const used = await Promise.all(Array.from({ length: TOGETHER }, async () =>
          (await (await cell.fetch(`https://auth-session-store${path}`, { method: 'POST', body })).json()).fresh))
        assert.equal(used.filter(fresh => fresh === true).length, 1, path)
        assert.equal(used.filter(fresh => fresh === false).length, TOGETHER - 1, path)
      }
    }
  })

  // The Durable Object's cell is bounded in bytes, inside the platform's
  // 128 KiB for one value: a nonce it has no room for is the caller's 400,
  // and the session is served on.
  await check('a session\'s cell at its byte bound: 400 ERR_AUTH_MALFORMED, then the same request served', async () => {
    const request = await generalRequest('door-do')
    const objects = await mf.getDurableObjectNamespace('AUTH_SESSION_STORE', 'door-do')
    const cell = objects.get(objects.idFromName(request()[2].headers['x-bsv-auth-your-nonce']))
    const post = async (path, nonce) =>
      await cell.fetch(`https://auth-session-store${path}`, { method: 'POST', body: JSON.stringify({ nonce, ttl_seconds: 3600 }) })
    const filler = []
    for (let size = 120_000; size >= 1;) {
      const nonce = String(filler.length % 10).repeat(size)
      const answer = await post('/consume', nonce)
      await answer.text()
      if (answer.status === 200) filler.push(nonce)
      else {
        assert.equal(answer.status, 413)
        size = Math.floor(size / 2)
      }
    }
    await refusedAs(await askDoor(...request()), 400, 'ERR_AUTH_MALFORMED')
    assert.equal((await post('/release', filler[0])).status, 204)
    await refusedAs(await askDoor(...request()), 402, 'ERR_PAYMENT_REQUIRED')
    return `${filler.reduce((sum, nonce) => sum + nonce.length, 0)} characters of nonces held`
  })

  // The storage client's typed error: the storage server's refusal of a
  // payment told from a call that got no answer, by a member.
  await check('the storage client: a refusal is answered, typed, every member as sent', async () => {
    const answer = await json(await mf.dispatchFetch(`${DOOR}/client/refused`))
    assert.deepEqual(answer, {
      side: 'answered',
      code: -32602,
      message: 'Transaction 8d3d4cdd rejected by network (invalid tx)',
      dataCode: 'ERR_TX_REFUSED',
      dataCause: null,
      dataRefusal: 'aborted',
      dataTxid: '8d3d4cdd',
      dataInput: null,
      data: { code: 'ERR_TX_REFUSED', refusal: 'aborted', txid: '8d3d4cdd' },
      name: 'WERR_INVALID_PARAMETER',
      parameter: 'tx'
    })
    return 'answered ERR_TX_REFUSED (aborted): refused, not taken'
  })

  await check('the storage client: a code and a cause never seen, input null, are read', async () => {
    const answer = await json(await mf.dispatchFetch(`${DOOR}/client/unknown-code`))
    assert.equal(answer.side, 'answered')
    assert.equal(answer.dataCode, 'ERR_NOT_YET_NAMED')
    assert.equal(answer.dataCause, 'aCauseNotYetNamed')
    assert.equal(answer.dataInput, null)
    assert.equal(answer.data.input, null)
    return 'answered ERR_NOT_YET_NAMED'
  })

  await check('the storage client: a connection dropped after the request is no answer', async () => {
    const answer = await json(await mf.dispatchFetch(`${DOOR}/client/dropped`))
    assert.equal(answer.side, 'no-answer', JSON.stringify(answer))
    const storage = await mf.getKVNamespace('AUTH_SESSIONS', 'storage')
    assert.equal(await storage.get('dropped-after-read'), '1', 'the stub read the request')
    return `no answer (${answer.error.slice(0, 60)}): may be taken`
  })

  await check('the storage client: a signed success is the call\'s value', async () => {
    const answer = await json(await mf.dispatchFetch(`${DOOR}/client/accepted`))
    assert.deepEqual(answer, { ok: { accepted: true, isMerge: false } })
    return 'the value, verified'
  })

  await check('the storage client: what is not the server\'s verified answer to the call is no answer', async () => {
    const cases = ['status-502', 'other-id', 'null-id', 'not-rpc', 'unsigned', 'other-key', 'body-changed']
    const sides = {}
    for (const label of cases) {
      sides[label] = (await json(await mf.dispatchFetch(`${DOOR}/client/${label}`))).side
    }
    assert.deepEqual(sides, Object.fromEntries(cases.map(c => [c, 'no-answer'])), JSON.stringify(sides))
    return `no answer: ${cases.join(', ')}`
  })

  console.log(lines.join('\n'))
  console.log(`reference client: ${lines.length - failed} of ${lines.length} checks pass`)
  if (failed > 0) process.exitCode = 1
} catch (error) {
  console.log(lines.join('\n'))
  console.error(error)
  process.exitCode = 1
} finally {
  await mf.dispose()
}
