// The single-use stores' conformance kit on workerd's D1, fully local.
// Miniflare runs the test Worker (src/lib.rs) with two local D1 bindings:
// CLAIMS (the claims table) and BROKEN (no table: every statement faults).
//   1. /kit: every law of D1PrefixStore and D1ClaimStore, in the isolate
//      (every N from 2 to 33, under every schedule of the kit), the
//      re-takes after a release, a release racing N claims, and N releases
//      then N claims among them (194 laws and 161).
//   2. /kit-wrong: a store that reads, awaits, then writes on the same D1
//      breaks both concurrent prefix laws at every N from 2 to 33.
//   3. N = 2, 8, 32 simultaneous requests: one prefix and one txid (one Won,
//      the rest SameTransaction); one prefix and N txids (one Won, the rest
//      OtherTransaction, then the winner bound for every later claim); one
//      idempotency key (one true).
//   4. A release frees only the attempt that took the claim: take, release,
//      a re-take by a second attempt, the first attempt's release again
//      (Unchanged), and the second still holds; `agent` on a row the
//      token-carrying take wrote (`<label>#<32 hex>`) and on a plain nonce
//      row (as its caller gave it, untouched by a take of that key).
//   5. A label ending in `#` and 32 lowercase hex characters is refused at
//      the token-less take; one holding `#` elsewhere is taken, released
//      by the release with no token, and taken again.
//   6. The payment kit under the node's word, and the memory a script's run is
//      allowed by default, on this target; and payments over a coin made before
//      Genesis.
// Nothing leaves this process; Miniflare is disposed on every exit path.
//
//   worker-build --release        (worker-build 0.8.4; writes build/)
//   npm ci && node run.mjs
import { resolve, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { randomBytes } from 'node:crypto'
import assert from 'node:assert/strict'

const { Miniflare } = await import(process.env.MINIFLARE_MODULE ?? 'miniflare')

const here = dirname(fileURLToPath(import.meta.url))
const SIZES = [2, 8, 32]
const KIT_SIZES = Array.from({ length: 32 }, (_, i) => i + 2)
const ns = `run-${Date.now()}-${randomBytes(4).toString('hex')}`
const hex64 = () => randomBytes(32).toString('hex')

const mf = new Miniflare({
  modules: true,
  scriptPath: resolve(here, 'build/worker/shim.mjs'),
  modulesRules: [
    { type: 'ESModule', include: ['**/*.js', '**/*.mjs'] },
    { type: 'CompiledWasm', include: ['**/*.wasm'] },
  ],
  compatibilityDate: '2024-01-01',
  d1Databases: ['CLAIMS', 'BROKEN'],
})

const lines = []
try {
  const call = async (method, path) => {
    const response = await mf.dispatchFetch(`http://kit.local${path}`, { method })
    const text = await response.text()
    assert.equal(response.status, 200, `${path}: ${text}`)
    return JSON.parse(text)
  }

  // 1. The kit in the isolate.
  const kit = await call('GET', `/kit?ns=${ns}`)
  assert.equal(kit.prefix.pass, true, JSON.stringify(kit.prefix))
  assert.deepEqual(kit.prefix.skipped, [])
  assert.equal(kit.prefix.checked.length, 6 * KIT_SIZES.length + 3)
  assert.deepEqual(kit.prefix.checked.at(-1), ['prefix: a release frees only its own attempt', 1])
  assert.equal(kit.claim.pass, true, JSON.stringify(kit.claim))
  assert.deepEqual(kit.claim.skipped, [])
  assert.equal(kit.claim.checked.length, 5 * KIT_SIZES.length + 1)
  for (const [side, law] of [
    ['prefix', 'prefix: N re-takes after a release'],
    ['prefix', 'prefix: a release racing N claims'],
    ['prefix', 'prefix: N releases, then N re-takes'],
    ['claim', 'claim: N re-takes after a release'],
    ['claim', 'claim: a release racing N claims'],
    ['claim', 'claim: N releases, then N claims'],
  ]) {
    assert.equal(kit[side].checked.filter(([l]) => l === law).length, KIT_SIZES.length, law)
  }
  lines.push(`kit: D1PrefixStore ${kit.prefix.checked.length} laws pass, D1ClaimStore ${kit.claim.checked.length} laws pass`)

  // 2. The read-await-write store on the same D1.
  const wrong = await call('GET', `/kit-wrong?ns=${ns}-wrong`)
  assert.equal(wrong.laws.length, KIT_SIZES.length * 2)
  for (const law of wrong.laws) {
    assert.equal(law.pass, false, JSON.stringify(law))
    assert.match(law.detail, new RegExp(`^the number of Won: answered ${law.n},`), JSON.stringify(law))
  }
  lines.push(`kit-wrong: ${wrong.laws.map(l => `N=${l.n} ${l.detail.split(',')[0].replace('the number of Won: answered', 'Won x')}`).join('; ')}`)

  // 3. Simultaneous requests.
  const claim = (prefix, txid) => call('POST', `/claim?prefix=${encodeURIComponent(prefix)}&txid=${txid}`)
  for (const n of SIZES) {
    const prefix = `${ns}/one/${n}`
    const txid = hex64()
    const words = (await Promise.all(Array.from({ length: n }, () => claim(prefix, txid)))).map(a => a.word ?? `fault ${a.fault}`)
    assert.equal(words.filter(w => w === 'Won').length, 1, words.join(','))
    assert.equal(words.filter(w => w === 'SameTransaction').length, n - 1, words.join(','))

    const many = `${ns}/many/${n}`
    const txids = Array.from({ length: n }, hex64)
    const answers = (await Promise.all(txids.map(t => claim(many, t)))).map(a => a.word ?? `fault ${a.fault}`)
    const winners = answers.flatMap((w, i) => (w === 'Won' ? [i] : []))
    assert.equal(winners.length, 1, answers.join(','))
    assert.equal(answers.filter(w => w === 'OtherTransaction').length, n - 1, answers.join(','))
    const later = (await Promise.all(txids.map(t => claim(many, t)))).map(a => a.word)
    later.forEach((w, i) => assert.equal(w, i === winners[0] ? 'SameTransaction' : 'OtherTransaction'))

    const key = `${ns}/key/${n}`
    const keys = await Promise.all(Array.from({ length: n }, () => call('POST', `/claim-key?key=${encodeURIComponent(key)}`)))
    assert.equal(keys.filter(a => a.won === true).length, 1, JSON.stringify(keys))
    assert.equal(keys.filter(a => a.won === false).length, n - 1, JSON.stringify(keys))
    lines.push(`N=${n} requests: one txid 1 Won + ${n - 1} SameTransaction; ${n} txids 1 Won + ${n - 1} OtherTransaction, winner bound after; one key 1 true + ${n - 1} false`)
  }

  // 4. A release frees only the attempt that took the claim.
  const late = await call('POST', `/late-release?prefix=${encodeURIComponent(`${ns}/late`)}&txid=${hex64()}`)
  assert.deepEqual(late.words, ['Won', 'Freed', 'Retaken', 'Unchanged', 'SameTransaction'], JSON.stringify(late))
  const agents = await call('POST', `/agents?prefix=${encodeURIComponent(`${ns}/gate`)}&key=${encodeURIComponent(`${ns}/key`)}`)
  assert.match(agents.token, /^[0-9a-f]{32}$/)
  assert.equal(agents.onPlain, 'Unknown')
  assert.deepEqual(agents.rows, [
    { nonce: `${ns}/gate`, agent: `door-label#${agents.token}` },
    { nonce: `${ns}/key`, agent: 'host:own-state#1' },
  ])
  lines.push(`attempt: take Won, release Freed, re-take Retaken, the first attempt's release again Unchanged, then SameTransaction; agent on a take's row door-label#<32 hex>, on a plain nonce row as given`)

  // 5. One rule tells a label from a token: a label that would read as
  //    carrying one is refused at the token-less take; one holding `#`
  //    elsewhere is taken and freed by the release with no token.
  const plain = await call('POST', `/plain-labels?prefix=${encodeURIComponent(`${ns}/plain`)}&txid=${hex64()}`)
  const refused = 'refused: the agent label must not end in \'#\' and 32 lowercase hex characters (it would be read as carrying an attempt token)'
  assert.deepEqual(plain.words, [[refused, 'Ok(())', refused], ['Won', 'Ok(())', 'Retaken']], JSON.stringify(plain))
  lines.push(`labels: one ending in '#' and 32 hex refused at the token-less take; 'host#1' Won, released, Retaken`)

  // 6. The exported payment check under the node's word, in the isolate,
  //    every payment through the key doors and the script door alike.
  const word = await call('GET', '/node-word')
  assert.ok(word.cases.length >= 4, JSON.stringify(word))
  for (const c of word.cases) console.log(`node-word ${c.group}: ${c.name}: ${c.got} (wanted ${c.want})`)
  const off = word.cases.filter(c => !c.holds)
  assert.deepEqual(off, [], `node-word: ${off.length} of ${word.cases.length} cases off`)
  lines.push(`node-word: ${word.cases.length} payments judged in the isolate, each as wanted`)
  assert.equal(word.doors, word.cases.length, `node-word: ${word.doors} of ${word.cases.length} cases answered alike by the key door and the script door`)
  lines.push(`script door: ${word.doors} cases answered in the isolate as the key door answers them`)

  // 7. The memory a script's run is allowed by default, on wasm32.
  const memory = await call('GET', '/script-memory')
  assert.equal(memory.instruction, 16)
  assert.equal(memory.checks.length, 22)
  for (const c of memory.checks) assert.ok(c.holds, `script-memory ${c.name}: ${c.detail}`)
  lines.push(`script-memory: ${memory.checks.length} checks hold in the isolate, an instruction counting ${memory.instruction} bytes, in ${memory.linearMemory} bytes of linear memory`)

  // 8. A coin made before Genesis, and the coins nearest it.
  const genesis = await call('GET', '/before-genesis')
  assert.equal(genesis.answers.length, 18)
  for (const a of genesis.answers) assert.equal(a.got, a.want, `before-genesis ${a.name}`)
  lines.push(`before-genesis: ${genesis.answers.length} payments answered in the isolate, each as wanted`)
} catch (e) {
  console.error('FAIL', e?.message ?? e)
  process.exitCode = 1
} finally {
  await mf.dispose()
}
for (const line of lines) console.log(line)
if (!process.exitCode) console.log('workerd D1 conformance: ok')
