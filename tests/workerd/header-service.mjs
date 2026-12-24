// A door whose header service is a Worker bound by name, fully local.
//
// Miniflare runs the door test Worker (door/src/lib.rs) twice: `bound`, with
// a second Worker bound as `HEADERS`, and `unbound`, with no such binding.
// Both reach any URL through one outbound Worker. The bound Worker and the
// outbound one run the same script, a stub header service, and each counts
// what it is asked. For every answer the stub can give:
//   - the bound door asks the bound Worker alone, never the URL;
//   - the unbound door asks the URL alone;
//   - the two doors ask the same paths and queries and answer alike.
// A payment proven at many heights is asked in one call a thousand heights,
// or one height at a time where the header service has no such route.
// Nothing leaves this process; Miniflare is disposed on every exit path.
//
//   (cd door && worker-build --release)   (worker-build 0.8.4; writes door/build/)
//   npm ci && node header-service.mjs
import { resolve, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import assert from 'node:assert/strict'

const { Miniflare } = await import(process.env.MINIFLARE_MODULE ?? 'miniflare')

const here = dirname(fileURLToPath(import.meta.url))
const URL_BASE = 'https://headers.test'

/**
 * The stub: `POST /stub` sets its answer, `GET /stub` gives what it was asked since.
 *
 * `held` (height to root) are the headers it holds beside `header`. `many` is
 * its answer at the route for many heights: `held`, one element for each
 * height held; a status; `malformed` or `error`; with none it has no such
 * route. `reads` is how many single reads it answers before it answers 429.
 * `retryAfter` is the `Retry-After` of its 429, when it names one.
 *
 * Four answers a door does not wait for or read to their end, as `mode` or as
 * `many`: `silent` (no answer), `stalled` (a body that begins and never ends),
 * `long` (the right answer, then spaces past the door's bound) and `endless`
 * (a body that keeps coming).
 */
const STUB = `
let mode = 'none', header = {}, asked = [], bodies = [], held = {}, many = null, reads = null, retryAfter = null
const refused = status => new Response('no', {
  status, headers: status === 429 && retryAfter !== null ? { 'retry-after': retryAfter } : {}
})
/** An 80-byte header carrying \`root\` (display hex), as hex. */
const headerHex = root => '01000000' + '00'.repeat(32) + root.match(/../g).reverse().join('') + '00'.repeat(12)
const forever = () => new Promise(resolve => setTimeout(resolve, 120000))
const spaces = new Uint8Array(65536).fill(32)
/** \`right\`'s text under a mode that has no end the door reads, or none. */
const unended = async (kind, right) => {
  if (kind === 'silent') { await forever(); return new Response('late') }
  if (kind === 'long') return new Response(right + ' '.repeat(262144))
  if (kind !== 'stalled' && kind !== 'endless') return null
  return new Response(new ReadableStream({
    start: controller => controller.enqueue(new TextEncoder().encode(right)),
    pull: async controller => { if (kind === 'stalled') await forever(); else controller.enqueue(spaces.slice()) }
  }))
}
export default {
  async fetch (request) {
    const url = new URL(request.url)
    if (url.pathname === '/stub') {
      if (request.method === 'GET') return Response.json(url.search === '?bodies' ? bodies : asked)
      ;({ mode, header, held = {}, many = null, reads = null, retryAfter = null } = await request.json())
      asked = []
      bodies = []
      return new Response('set')
    }
    asked.push(request.method + ' ' + url.origin + ' ' + url.pathname + url.search)
    const success = value => Response.json({ status: 'success', value })
    if (url.pathname === '/findHeaderHexForHeights') {
      const body = await request.text()
      bodies.push(request.headers.get('content-type') + ' ' + body)
      if (many === null) return new Response('no such route', { status: 404 })
      if (/^[0-9]+$/.test(many)) return refused(Number(many))
      if (many === 'malformed') return new Response('<html>')
      if (many === 'error') return Response.json({ status: 'error', value: null })
      const headers = JSON.parse(body).heights.filter(height => height in held)
        .map(height => ({ height, hex: headerHex(held[height]) }))
      return await unended(many, JSON.stringify({ status: 'success', value: headers })) ?? success(headers)
    }
    if (reads !== null && url.pathname === '/findHeaderHexForHeight' && reads-- <= 0) {
      return refused(429)
    }
    if (/^[0-9]+$/.test(mode)) return refused(Number(mode))
    if (mode === 'throws') throw new Error('the stub throws')
    if (mode === 'malformed') return new Response('<html>')
    if (mode === 'not-found') return Response.json({ status: 'success' })
    if (mode === 'error') return Response.json({ status: 'error', value: null })
    const unread = await unended(mode, JSON.stringify({ status: 'success', value: { merkleRoot: header.root } }))
    if (unread !== null) return unread
    if (url.pathname === '/findChainTipHeaderHex') {
      return success({ height: 967896, time: 1765000000, hash: 'aa'.repeat(32), previousHash: 'bb'.repeat(32) })
    }
    if (url.pathname === '/findHeaderHexForHeight' && url.searchParams.get('height') === String(header.height)) {
      return success({ merkleRoot: mode === 'other-root' ? '00'.repeat(32) : header.root })
    }
    if (url.pathname === '/findHeaderHexForHeight' && url.searchParams.get('height') in held) {
      return success({ merkleRoot: held[url.searchParams.get('height')] })
    }
    return new Response('no such route', { status: 404 })
  }
}`

const stub = name => ({ name, modules: true, script: STUB, compatibilityDate: '2024-01-01' })
const door = (name, serviceBindings) => ({
  name,
  modules: true,
  scriptPath: resolve(here, 'door/build/worker/shim.mjs'),
  modulesRules: [
    { type: 'ESModule', include: ['**/*.js', '**/*.mjs'] },
    { type: 'CompiledWasm', include: ['**/*.wasm'] }
  ],
  compatibilityDate: '2024-01-01',
  bindings: { ROLE: 'door' },
  serviceBindings,
  outboundService: 'by-url'
})
const mf = new Miniflare({
  workers: [door('bound', { HEADERS: 'by-name' }), door('unbound', {}), stub('by-name'), stub('by-url')]
})

const HEADER = '/findHeaderHexForHeight?height=900000'
const TIP = '/findChainTipHeaderHex'
/** Each answer of the stub: what a door answers, and what it asks. */
const CASES = [
  ['good', { status: 200, satoshis: 100 }, [HEADER, TIP]],
  ['other-root', { status: 400, code: 'ERR_PAYMENT_INVALID' }, [HEADER]],
  ...['not-found', 'error', 'malformed', 'throws', 'silent', 'stalled', 'long', 'endless', '400', '404', '429', '500', '503']
    .map(mode => [mode, { status: 503, code: 'ERR_HEADER_SERVICE_UNAVAILABLE' }, [HEADER]])
]

let passed = 0
let failed = 0
const check = async (name, fn) => {
  try {
    await fn()
    passed++
    console.log(`ok   ${name}`)
  } catch (error) {
    failed++
    console.log(`FAIL ${name}: ${String(error.message ?? error).split('\n').slice(0, 12).join(' ')}`)
  }
}

try {
  const call = async (worker, path, init) => await (await mf.getWorker(worker)).fetch(`http://${worker}.test${path}`, init)
  const header = await (await call('bound', '/header-service/payment')).json()
  assert.equal(header.height, 900000)
  /** `worker`'s answer while both stubs answer `mode`, and what each stub was asked. */
  const ask = async (worker, mode, url = URL_BASE, path = '/header-service') => {
    for (const name of ['by-name', 'by-url']) {
      await (await call(name, '/stub', { method: 'POST', body: JSON.stringify({ mode, header }) })).text()
    }
    const query = url === null ? '' : `?url=${encodeURIComponent(url)}`
    const asked = Date.now()
    const answer = await (await call(worker, `${path}${query}`)).json()
    const waited = Date.now() - asked
    // The door waits 10 seconds for an answer, and no longer.
    if (['silent', 'stalled'].includes(mode)) assert.ok(waited >= 9_000 && waited < 20_000, `waited ${waited} ms`)
    return {
      answer,
      byName: await (await call('by-name', '/stub')).json(),
      byUrl: await (await call('by-url', '/stub')).json()
    }
  }
  // The stub has no route for many heights here: it is asked once, then the height is read alone.
  const lines = (origin, paths) => [`POST ${origin} /findHeaderHexForHeights`, ...paths.map(path => `GET ${origin} ${path}`)]
  const held = (answer, want) => {
    const { text, ...rest } = answer
    assert.deepEqual(rest, want, JSON.stringify(answer))
  }

  for (const [mode, want, paths] of CASES) {
    await check(`${mode}: the bound door asks the binding, no request to the URL; the unbound door asks the URL; both answer ${want.code ?? 'the satoshis'}`, async () => {
      const bound = await ask('bound', mode)
      held(bound.answer, want)
      assert.deepEqual(bound.byName, lines('https://header-service.invalid', paths))
      assert.deepEqual(bound.byUrl, [], 'the bound door asked the URL')
      const unbound = await ask('unbound', mode)
      held(unbound.answer, want)
      assert.deepEqual(unbound.byName, [])
      assert.deepEqual(unbound.byUrl, lines(URL_BASE, paths))
      // The text of a fetch that failed is the runtime's own.
      if (mode !== 'throws') assert.equal(bound.answer.text, unbound.answer.text)
    })
  }

  await check('the byte source\'s check: the bound door asks the binding, no request to the URL; the payment is taken', async () => {
    const { answer, byName, byUrl } = await ask('bound', 'good', URL_BASE, '/header-service/source')
    held(answer, { status: 200, satoshis: 100 })
    assert.deepEqual(byName, lines('https://header-service.invalid', [HEADER, TIP]))
    assert.deepEqual(byUrl, [])
  })
  await check('the binding alone, no URL: the payment is taken', async () => {
    const { answer, byUrl } = await ask('bound', 'good', null)
    held(answer, { status: 200, satoshis: 100 })
    assert.deepEqual(byUrl, [])
  })
  await check('neither: ERR_SERVER_MISCONFIGURED, nothing asked', async () => {
    const { answer, byName, byUrl } = await ask('unbound', 'good', null)
    held(answer, { status: 500, code: 'ERR_SERVER_MISCONFIGURED' })
    assert.deepEqual([byName, byUrl], [[], []])
  })

  // A payment proven at many heights: what each door asks, counted by route.
  const MANY = 'POST /findHeaderHexForHeights'
  const ONE = 'GET /findHeaderHexForHeight'
  const TIP_HEIGHT = 'GET /findChainTipHeaderHex'
  const TAKEN = { status: 200, satoshis: 100 }
  const UNANSWERED = { status: 503, code: 'ERR_HEADER_SERVICE_UNAVAILABLE' }
  const MISMATCH = { status: 400, code: 'ERR_PAYMENT_INVALID' }
  const byRoute = asked => {
    const counts = {}
    for (const line of asked) {
      const [method, , path] = line.split(' ')
      const route = `${method} ${path.split('?')[0]}`
      counts[route] = (counts[route] ?? 0) + 1
    }
    return counts
  }
  const paymentRoots = async heights =>
    Object.fromEntries((await (await call('bound', `/header-service/payment?heights=${heights}`)).json()).roots)
  /** Both doors on a payment at `heights` heights: the answer, the calls by route, the bodies sent to the route for many. */
  const manyCheck = (name, heights, stubOf, want, counts, then = () => {}) => check(name, async () => {
    const roots = await paymentRoots(heights)
    assert.equal(Object.keys(roots).length, heights)
    const set = JSON.stringify({ mode: 'good', header: {}, held: roots, ...stubOf(roots) })
    for (const [worker, asks, other] of [['bound', 'by-name', 'by-url'], ['unbound', 'by-url', 'by-name']]) {
      for (const stub of [asks, other]) await (await call(stub, '/stub', { method: 'POST', body: set })).text()
      const answer = await (await call(worker, `/header-service?heights=${heights}&url=${encodeURIComponent(URL_BASE)}`)).json()
      const asked = await (await call(asks, '/stub')).json()
      const got = JSON.stringify(byRoute(asked))
      assert.equal(got, JSON.stringify(counts), `${worker}: calls by route ${got}, want ${JSON.stringify(counts)}`)
      held(answer, want)
      assert.deepEqual(await (await call(other, '/stub')).json(), [], `${worker}: the other way was asked`)
      const singles = asked.filter(line => line.startsWith('GET ') && line.includes('/findHeaderHexForHeight?'))
      assert.equal(new Set(singles).size, singles.length, `${worker}: a height was read twice`)
      then({ answer, bodies: await (await call(asks, '/stub?bodies')).json() })
    }
  })
  const range = (from, count) => Array.from({ length: count }, (_, k) => from + k)

  await manyCheck('300 heights, the route for many present: one call, and the tip', 300,
    () => ({ many: 'held' }), TAKEN, { [MANY]: 1, [TIP_HEIGHT]: 1 },
    ({ bodies }) => assert.deepEqual(bodies, [`application/json ${JSON.stringify({ heights: range(900000, 300) })}`]))
  await manyCheck('1,001 heights, the route for many present: two calls, at most 1,000 heights each', 1001,
    () => ({ many: 'held' }), TAKEN, { [MANY]: 2, [TIP_HEIGHT]: 1 },
    ({ bodies }) => assert.deepEqual(
      bodies.map(body => JSON.parse(body.slice('application/json '.length)).heights),
      [range(900000, 1000), [901000]]))
  for (const status of ['404', '405']) {
    await manyCheck(`300 heights, the route for many answers ${status}: each height read once`, 300,
      () => ({ many: status }), TAKEN, { [MANY]: 1, [ONE]: 300, [TIP_HEIGHT]: 1 })
  }
  await manyCheck('300 heights read one at a time, the tenth read answers 429: ten reads, not judged', 300,
    () => ({ many: '404', reads: 9 }), UNANSWERED, { [MANY]: 1, [ONE]: 10 },
    ({ answer }) => assert.match(answer.text, /height 900009/))
  for (const many of ['429', '400', '500', '503', 'malformed', 'error', 'silent', 'stalled', 'long', 'endless']) {
    await manyCheck(`300 heights, the route for many answers ${many}: no further call, not judged`, 300,
      () => ({ many }), UNANSWERED, { [MANY]: 1 },
      ({ answer }) => assert.match(answer.text, /height 900000/))
  }
  await manyCheck('the route for many answers 429 with a Retry-After: the wait is in the answer', 300,
    () => ({ many: '429', retryAfter: '30' }), { ...UNANSWERED, retryAfter: 30 }, { [MANY]: 1 })
  await manyCheck('a single read answers 429 with a Retry-After: the wait is in the answer', 300,
    () => ({ many: '404', reads: 9, retryAfter: '30' }), { ...UNANSWERED, retryAfter: 30 }, { [MANY]: 1, [ONE]: 10 })
  await manyCheck('a height not held is absent from the answer: its root is unanswered, the payment not judged', 300,
    ({ 900150: _, ...held }) => ({ many: 'held', held }), UNANSWERED, { [MANY]: 1 },
    ({ answer }) => assert.match(answer.text, /height 900150/))
  await manyCheck('a height not held, and another whose header carries another root: the payment is refused', 300,
    ({ 900150: _, ...held }) => ({ many: 'held', held: { ...held, 900200: '00'.repeat(32) } }), MISMATCH, { [MANY]: 1 },
    ({ answer }) => assert.match(answer.text, /900200/))

  console.log(`header service: ${passed} of ${passed + failed} checks pass`)
  if (failed > 0) process.exitCode = 1
} catch (error) {
  console.error(error)
  process.exitCode = 1
} finally {
  await mf.dispose()
}
