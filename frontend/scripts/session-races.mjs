import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { SourceTextModule, SyntheticModule, createContext } from 'node:vm'
import ts from 'typescript'

let fetchHandler
const context = createContext({ Headers, Response, AbortController,
    fetch: (...args) => fetchHandler(...args) })
const modules = new Map()
function mock(name, values) {
    const module = new SyntheticModule(Object.keys(values), function () {
        for (const [key, value] of Object.entries(values)) this.setExport(key, value)
    }, { context })
    modules.set(name, module)
}
mock('../i18n', { apiErrorMessage: code => code, t: key => key })
mock('pinia', { defineStore: (_name, options) => options })
mock('../browserPreferences', { markPasskeyOnboardingShown: () => {} })
mock('../webauthn', { explicitPasskeyLogin: async () => {}, conditionalPasskeyLogin: async () => {} })
for (const [name, file] of [['../api/http', '../src/api/http.ts'], ['session', '../src/stores/session.ts']]) {
    const source = await readFile(new URL(file, import.meta.url), 'utf8')
    modules.set(name, new SourceTextModule(ts.transpileModule(source, {
        compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 }
    }).outputText, { context }))
}
async function link(module) {
    if (module.status === 'unlinked') await module.link(specifier => {
        const dependency = modules.get(specifier)
        assert(dependency, `Unexpected module ${specifier}`)
        return dependency
    })
    if (module.status === 'linked') await module.evaluate()
}
await link(modules.get('../api/http'))
await link(modules.get('session'))
const http = modules.get('../api/http').namespace
const options = modules.get('session').namespace.useSession
const session = options.state()
for (const [key, action] of Object.entries(options.actions)) session[key] = action.bind(session)
let invalidations = 0
http.setUnauthorizedHandler(() => { invalidations++; session.clear() })
function deferredFetch() {
    let finish
    fetchHandler = () => new Promise(resolve => { finish = resolve })
    return value => finish(new Response(JSON.stringify(value.body), { status: value.status ?? 200 }))
}
for (const request of [() => http.api('/tasks'), () => http.download('/tasks/package')]) {
    const finish = deferredFetch()
    const pending = request().catch(error => error)
    http.advanceSessionRevision()
    session.user = { id: 2 }
    finish({ status: 401, body: { code: 'UNAUTHORIZED' } })
    assert.equal((await pending).status, 401)
    assert.equal(session.user.id, 2)
    assert.equal(invalidations, 0, 'Stale unauthorized response invalidated a newer login')
}
for (const clear of [true, false]) {
    const finish = deferredFetch()
    const pending = session.load()
    session.clear()
    if (!clear) session.user = { id: 2 }
    finish({ body: { user: { id: 1 } } })
    await pending
    assert.equal(session.user?.id ?? null, clear ? null : 2, 'Stale profile response restored an old session')
}
fetchHandler = async () => new Response(JSON.stringify({ code: 'UNAUTHORIZED' }), { status: 401 })
await assert.rejects(http.api('/tasks'), error => error.status === 401)
assert.equal(invalidations, 1, 'Current unauthorized response did not expire the session')
assert.equal(session.user, null)
console.log('Session race regressions passed: stale API/download 401 and profile responses ignored; current 401 expires login.')
