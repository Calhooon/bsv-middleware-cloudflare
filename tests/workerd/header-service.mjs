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

/** The stub: `POST /stub` sets its answer, `GET /stub` gives what it was asked since. */
const STUB = `
let mode = 'none', header = {}, asked = []
export default {
  async fetch (request) {
    const url = new URL(request.url)
    if (url.pathname === '/stub') {
      if (request.method === 'GET') return Response.json(asked)
      ;({ mode, header } = await request.json())
      asked = []
      return new Response('set')
    }
    asked.push(request.method + ' ' + url.origin + ' ' + url.pathname + url.search)
    const success = value => Response.json({ status: 'success', value })
    if (/^[0-9]+$/.test(mode)) return new Response('no', { status: Number(mode) })
    if (mode === 'throws') throw new Error('the stub throws')
    if (mode === 'malformed') return new Response('<html>')
    if (mode === 'not-found') return Response.json({ status: 'success' })
    if (mode === 'error') return Response.json({ status: 'error', value: null })
    if (url.pathname === '/findChainTipHeaderHex') {
      return success({ height: 967896, time: 1765000000, hash: 'aa'.repeat(32), previousHash: 'bb'.repeat(32) })
    }
    if (url.pathname === '/findHeaderHexForHeight' && url.searchParams.get('height') === String(header.height)) {
      return success({ merkleRoot: mode === 'other-root' ? '00'.repeat(32) : header.root })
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
  ...['not-found', 'error', 'malformed', 'throws', '400', '404', '429', '500', '503']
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
    const answer = await (await call(worker, `${path}${query}`)).json()
    return {
      answer,
      byName: await (await call('by-name', '/stub')).json(),
      byUrl: await (await call('by-url', '/stub')).json()
    }
  }
  const lines = (origin, paths) => paths.map(path => `GET ${origin} ${path}`)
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

  console.log(`header service: ${passed} of ${passed + failed} checks pass`)
  if (failed > 0) process.exitCode = 1
} catch (error) {
  console.error(error)
  process.exitCode = 1
} finally {
  await mf.dispose()
}
