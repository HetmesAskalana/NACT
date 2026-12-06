import { spawn } from 'node:child_process'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

export async function createCdpHarness(options = {}) {
    const userDataDir = await mkdtemp(join(tmpdir(), 'nact-cdp-'))
    const browser = spawn(
        options.chromium || process.env.CHROMIUM_BIN || '/usr/bin/chromium',
        [
            '--headless=new',
            '--no-sandbox',
            '--disable-gpu',
            '--disable-background-networking',
            '--disable-component-update',
            '--disable-default-apps',
            '--disable-extensions',
            '--disable-sync',
            '--metrics-recording-only',
            '--no-first-run',
            '--remote-debugging-pipe',
            `--user-data-dir=${userDataDir}`,
            ...(options.arguments || [])
        ],
        { stdio: ['ignore', 'ignore', 'pipe', 'pipe', 'pipe'] }
    )
    const writer = browser.stdio[3]
    const reader = browser.stdio[4]
    let nextId = 1
    let buffer = Buffer.alloc(0)
    const pending = new Map()
    const listeners = new Set()

    reader.on('data', (chunk) => {
        buffer = Buffer.concat([buffer, chunk])
        for (;;) {
            const delimiter = buffer.indexOf(0)
            if (delimiter < 0) break
            const raw = buffer.subarray(0, delimiter).toString('utf8')
            buffer = buffer.subarray(delimiter + 1)
            if (!raw) continue
            const message = JSON.parse(raw)
            if (message.id) {
                const request = pending.get(message.id)
                if (!request) continue
                pending.delete(message.id)
                if (message.error) request.reject(new Error(`${request.method}: ${message.error.message}`))
                else request.resolve(message.result || {})
                continue
            }
            for (const listener of listeners) listener(message)
        }
    })

    function send(method, params = {}, sessionId) {
        const id = nextId++
        return new Promise((resolve, reject) => {
            pending.set(id, { method, resolve, reject })
            writer.write(`${JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) })}\0`)
        })
    }

    function onEvent(listener) {
        listeners.add(listener)
        return () => listeners.delete(listener)
    }

    function waitEvent(method, sessionId, timeoutMs = 15000) {
        return new Promise((resolve, reject) => {
            let timer
            const remove = onEvent((message) => {
                if (message.method !== method || (sessionId && message.sessionId !== sessionId)) return
                clearTimeout(timer)
                remove()
                resolve(message.params || {})
            })
            timer = setTimeout(() => {
                remove()
                reject(new Error(`Timed out waiting for ${method}`))
            }, timeoutMs)
        })
    }

    async function evaluate(sessionId, expression) {
        const response = await send(
            'Runtime.evaluate',
            { expression, awaitPromise: true, returnByValue: true },
            sessionId
        )
        if (response.exceptionDetails) {
            throw new Error(
                response.exceptionDetails.exception?.description
                    || response.exceptionDetails.text
                    || 'Browser evaluation failed.'
            )
        }
        return response.result?.value
    }

    async function waitFor(sessionId, expression, timeoutMs = 15000) {
        const deadline = Date.now() + timeoutMs
        while (Date.now() < deadline) {
            const ready = await evaluate(
                sessionId,
                `(() => { try { return Boolean(${expression}) } catch { return false } })()`
            )
            if (ready) return
            await new Promise((resolve) => setTimeout(resolve, 60))
        }
        const text = await evaluate(sessionId, "document.body?.innerText.slice(0, 3000) || ''")
        throw new Error(`Timed out waiting for ${expression}\nVisible text:\n${text}`)
    }

    async function createPage({ width = 1280, height = 900, mobile = false, scripts = [] } = {}) {
        const context = await send('Target.createBrowserContext')
        const target = await send('Target.createTarget', {
            url: 'about:blank',
            browserContextId: context.browserContextId
        })
        const attached = await send('Target.attachToTarget', {
            targetId: target.targetId,
            flatten: true
        })
        const sessionId = attached.sessionId
        await Promise.all([
            send('Page.enable', {}, sessionId),
            send('Runtime.enable', {}, sessionId),
            send('Network.enable', {}, sessionId),
            send('Log.enable', {}, sessionId)
        ])
        await send('Emulation.setDeviceMetricsOverride', {
            width,
            height,
            deviceScaleFactor: 1,
            mobile,
            screenWidth: width,
            screenHeight: height
        }, sessionId)
        for (const source of scripts) {
            await send('Page.addScriptToEvaluateOnNewDocument', { source }, sessionId)
        }
        return { contextId: context.browserContextId, sessionId }
    }

    async function navigate(sessionId, url) {
        const loaded = waitEvent('Page.loadEventFired', sessionId)
        await send('Page.navigate', { url }, sessionId)
        await loaded
        await waitFor(sessionId, "document.readyState === 'complete'")
    }

    async function closePage(page) {
        await send('Target.disposeBrowserContext', { browserContextId: page.contextId })
    }

    async function close() {
        await send('Browser.close').catch(() => undefined)
        await Promise.race([
            new Promise((resolve) => browser.once('exit', resolve)),
            new Promise((resolve) => setTimeout(resolve, 1500))
        ])
        if (browser.exitCode === null) browser.kill('SIGKILL')
        await rm(userDataDir, { recursive: true, force: true, maxRetries: 3, retryDelay: 50 })
    }

    return {
        browser,
        close,
        closePage,
        createPage,
        evaluate,
        navigate,
        onEvent,
        send,
        waitEvent,
        waitFor
    }
}

export function assert(condition, message) {
    if (!condition) throw new Error(message)
}
