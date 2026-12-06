import { createServer } from 'node:http'
import { mkdir, readFile, readdir, unlink, writeFile } from 'node:fs/promises'
import { extname, join, normalize, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { assert, createCdpHarness } from './cdp-harness.mjs'

const dist = fileURLToPath(new URL('../../dist/frontend/', import.meta.url))
const defaultOutput = fileURLToPath(new URL('../../dist/docs/screenshots/passkey-flow/', import.meta.url))
const outputDirectory = resolve(process.env.NACT_PREVIEW_DIR || defaultOutput)
const mime = {
    '.css': 'text/css',
    '.html': 'text/html',
    '.js': 'application/javascript',
    '.svg': 'image/svg+xml'
}
const userPermissionCodes = ['PERM_TASK_CREATE', 'PERM_TASK_VIEW_OWN', 'PERM_TASK_UPDATE_OWN',
    'PERM_TASK_CONFIRM_OWN', 'PERM_TASK_CANCEL_OWN', 'PERM_TASK_PACKAGE_DOWNLOAD', 'PERM_NOTIFICATION_CONFIG_OWN']
const user = {
    id: 42,
    username: 'screenshot_user',
    email: 'screenshot@example.com',
    emailVerified: true,
    email_verified: true,
    displayName: 'Screenshot User',
    display_name: 'Screenshot User',
    selfPermissionMask: 0,
    self_permission_mask: 0,
    permissionCodes: userPermissionCodes,
    permission_codes: userPermissionCodes,
    preferredLocale: 'zh'
}
const deviceIdentifiers = {
    first: 'Mac · Chrome 126 · macOS 14.5',
    second: 'iPad · Safari 18 · iOS 18',
    next: 'Android device · Chrome 126 · Android 15'
}
function json(response, body, status = 200, headers = {}) {
    response.writeHead(status, { 'Content-Type': 'application/json', ...headers })
    response.end(JSON.stringify(body))
}

function cookie(request, name) {
    const match = String(request.headers.cookie || '').match(new RegExp(`(?:^|; )${name}=([^;]*)`, 'u'))
    return match?.[1] || ''
}

async function readJsonBody(request) {
    const chunks = []
    for await (const chunk of request) chunks.push(chunk)
    return chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : null
}

function authorizationDetails(purpose) {
    return {
        purpose,
        target_credentials: purpose === 'DELETE'
            ? [{ device_identifier: deviceIdentifiers.first }]
            : [],
        new_device_identifier: purpose === 'DELETE' ? null : deviceIdentifiers.next,
        request_device: 'Mac',
        request_browser: 'Chrome 126',
        request_platform: 'macOS 14.5',
        request_ip: '203.0.113.42',
        requested_at: '2030-01-01T07:50:00+08:00',
        expires_at: '2030-01-01T08:00:00+08:00'
    }
}

function inventory(stale) {
    return {
        enabled: true,
        max_credentials: 10,
        inactivity_threshold_days: 180,
        credentials: [
            {
                id: 7,
                device_identifier: deviceIdentifiers.first,
                note: '办公室工作站',
                transports: 'internal',
                backup_eligible: true,
                backup_state: true,
                discoverable: true,
                status: 'ACTIVE',
                created_at: '2025-08-01T09:00:00+08:00',
                last_used_at: stale ? '2025-12-01T09:00:00+08:00' : '2026-07-27T09:00:00+08:00',
                last_activity_at: stale ? '2025-12-01T09:00:00+08:00' : '2026-07-27T09:00:00+08:00',
                inactive_180_days: stale
            },
            {
                id: 8,
                device_identifier: deviceIdentifiers.second,
                note: null,
                transports: 'usb',
                backup_eligible: false,
                backup_state: false,
                discoverable: true,
                status: 'ACTIVE',
                created_at: '2026-07-01T09:00:00+08:00',
                last_used_at: null,
                last_activity_at: '2026-07-01T09:00:00+08:00',
                inactive_180_days: false
            }
        ]
    }
}

function creationOptions() {
    const challenge = Buffer.alloc(32, 5).toString('base64url')
    return {
        challenge,
        rp: { id: 'localhost', name: 'NACT' },
        user: {
            id: Buffer.alloc(32, 9).toString('base64url'),
            name: user.username,
            displayName: user.displayName
        },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
        timeout: 60000,
        attestation: 'none',
        authenticatorSelection: {
            residentKey: 'required',
            requireResidentKey: true,
            userVerification: 'required'
        }
    }
}

async function apiResponse(request, response, pathname) {
    const method = request.method || 'GET'
    const body = !['GET', 'HEAD'].includes(method) ? await readJsonBody(request) : null
    const scenario = cookie(request, 'NACT_CAPTURE_SCENARIO')
    const authenticated = cookie(request, 'NACT_SESSION') === 'screenshot-session'
    if (pathname === '/api/auth/me') {
        json(response, { authenticated, user: authenticated ? user : null })
        return
    }
    if (pathname === '/api/auth/passkeys/capabilities') {
        json(response, { enabled: true })
        return
    }
    if (pathname === '/api/auth/passkeys/authorization/status' && method === 'POST') {
        const transferred = scenario === 'link-browser-transfer'
        json(response, {
            status: transferred ? 'AUTHORIZED' : 'EMAIL_PENDING',
            purpose: 'ADD',
            continue_here: !transferred,
            cancel_here: transferred,
            expires_at: '2030-01-01T08:00:00+08:00'
        })
        return
    }
    if (pathname === '/api/auth/passkeys/authorization/stream' && method === 'GET') {
        response.writeHead(204)
        response.end()
        return
    }
    if (pathname === '/api/auth/passkeys/authorization/inspect' && method === 'POST') {
        json(response, {
            ...authorizationDetails(body?.purpose),
            same_initiating_context: scenario === 'same-initiating-context'
        })
        return
    }
    if (pathname === '/api/auth/passkeys/authorization/verify' && method === 'POST') {
        const continueHere = ['LINK_BROWSER', 'LINK_PAGE_FOR_INITIATING_BROWSER']
            .includes(body?.completion_target)
        json(response, {
            ...authorizationDetails(body?.purpose),
            continue_here: continueHere,
            ...(continueHere ? { continuation_token: 'screenshot-email-continuation' } : {})
        }, 200, continueHere ? {
            'Set-Cookie': 'NACT_PASSKEY_AUTH=screenshot-restricted; Path=/api/auth/passkeys; HttpOnly; SameSite=Strict'
        } : {})
        return
    }
    if (pathname === '/api/auth/passkeys/registration/options' && method === 'POST') {
        json(response, { ceremony_id: 'screenshot-ceremony', publicKey: creationOptions() })
        return
    }
    if (pathname === '/api/auth/passkeys/registration/finish' && method === 'POST') {
        json(response, {
            ok: true,
            sessions_revoked: false,
            fresh_login_required: false
        }, 200, {
            'Set-Cookie': 'NACT_PASSKEY_AUTH=; Path=/api/auth/passkeys; Max-Age=0; HttpOnly; SameSite=Strict'
        })
        return
    }
    if (pathname === '/api/auth/passkeys' && method === 'DELETE') {
        json(response, { ok: true, sessions_revoked: true, fresh_login_required: false }, 200, {
            'Set-Cookie': 'NACT_PASSKEY_AUTH=; Path=/api/auth/passkeys; Max-Age=0; HttpOnly; SameSite=Strict'
        })
        return
    }
    if (pathname === '/api/auth/passkeys' && method === 'GET') {
        json(response, inventory(scenario === 'stale'))
        return
    }
    if (pathname === '/api/profile') {
        json(response, {
            username: user.username,
            email: user.email,
            email_verified: true,
            display_name: user.displayName,
            status: 'ACTIVE',
            last_login_at: '2026-07-28T09:30:00+08:00'
        })
        return
    }
    if (pathname === '/api/notifications/settings') {
        json(response, {
            email_verified: true,
            email_enabled: true,
            email_policy: 'DIGEST',
            digest_interval_minutes: 15,
            ready_notify_immediately: true,
            default_task_email_enabled: true
        })
        return
    }
    if (pathname === '/api/pki/health') {
        json(response, { ca_abnormal: false })
        return
    }
    json(response, { code: 'UNEXPECTED_API_REQUEST' }, 500)
}

const server = createServer(async (request, response) => {
    const pathname = new URL(request.url || '/', 'http://127.0.0.1').pathname
    if (pathname.startsWith('/api/')) {
        await apiResponse(request, response, pathname)
        return
    }
    const requested = pathname === '/' ? 'index.html' : pathname.slice(1)
    const safe = normalize(requested).replace(/^(?:\.\.(?:\/|\\|$))+/u, '')
    try {
        const content = await readFile(join(dist, safe))
        response.writeHead(200, { 'Content-Type': mime[extname(safe)] || 'application/octet-stream' })
        response.end(content)
    } catch {
        const content = await readFile(join(dist, 'index.html'))
        response.writeHead(200, { 'Content-Type': 'text/html' })
        response.end(content)
    }
})

const stablePageScript = `
    localStorage.setItem('nact.locale', 'zh')
    Object.defineProperty(PublicKeyCredential, 'isConditionalMediationAvailable', {
        configurable: true,
        value: async () => false
    })
    addEventListener('DOMContentLoaded', () => {
        const style = document.createElement('style')
        style.dataset.nactPreviewCaptureOnly = 'true'
        style.textContent = '*,*::before,*::after{animation-duration:0.001ms!important;animation-delay:0ms!important;transition:none!important;caret-color:transparent!important}'
        document.head.append(style)
    })
`

const pendingCreationScript = `
    Object.defineProperty(navigator.credentials, 'create', {
        configurable: true,
        value: () => new Promise(() => {})
    })
`

const standaloneRuntime = `
(() => {
    const drawCanvas = (canvas) => {
        const rect = canvas.getBoundingClientRect()
        const width = Math.max(1, Math.round(rect.width))
        const height = Math.max(1, Math.round(rect.height))
        const ratio = Math.min(window.devicePixelRatio || 1, 1.5)
        canvas.width = Math.round(width * ratio)
        canvas.height = Math.round(height * ratio)
        const context = canvas.getContext('2d')
        if (!context) return
        context.setTransform(ratio, 0, 0, ratio, 0, 0)
        context.clearRect(0, 0, width, height)
        context.lineCap = 'round'
        let seed = (Math.imul(width, 2654435761) ^ Math.imul(height, 1597334677) ^ 0x4e414354) >>> 0
        const random = () => {
            seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0
            return seed / 4294967296
        }
        const compact = width <= 600
        const count = Math.max(compact ? 18 : 42, Math.min(compact ? 28 : 64, Math.round(width * height / (compact ? 18000 : 26000))))
        const points = Array.from({ length: count }, () => ({
            x: random() * width,
            y: random() * height,
            radius: 0.7 + random() * 0.65,
            opacity: 0.24 + random() * 0.2
        }))
        const maxDistance = compact ? 118 : 142
        const maxDistanceSquared = maxDistance * maxDistance
        let links = 0
        for (let first = 0; first < points.length; first += 1) {
            for (let second = first + 1; second < points.length; second += 1) {
                const deltaX = points[first].x - points[second].x
                const deltaY = points[first].y - points[second].y
                const distanceSquared = deltaX * deltaX + deltaY * deltaY
                if (distanceSquared >= maxDistanceSquared) continue
                const strength = 1 - distanceSquared / maxDistanceSquared
                context.beginPath()
                context.moveTo(points[first].x, points[first].y)
                context.lineTo(points[second].x, points[second].y)
                context.strokeStyle = 'rgba(34, 130, 150, ' + strength * 0.18 + ')'
                context.lineWidth = 0.55 + strength * 0.28
                context.stroke()
                links += 1
            }
        }
        for (const point of points) {
            context.beginPath()
            context.arc(point.x, point.y, point.radius, 0, Math.PI * 2)
            context.fillStyle = 'rgba(25, 126, 148, ' + point.opacity + ')'
            context.fill()
        }
        canvas.dataset.points = String(points.length)
        canvas.dataset.links = String(links)
        canvas.dataset.pointerLinks = '0'
        canvas.dataset.frame = '1'
        canvas.dataset.motion = 'reduced'
        canvas.dataset.state = 'static'
    }
    let scheduled = false
    const render = () => {
        scheduled = false
        document.querySelectorAll('canvas.login-nest-field').forEach(drawCanvas)
        document.querySelectorAll('[data-nact-preview-scroll-top]').forEach((element) => {
            element.scrollTop = Number(element.dataset.nactPreviewScrollTop || 0)
            element.scrollLeft = Number(element.dataset.nactPreviewScrollLeft || 0)
        })
        const focusTarget = document.querySelector('[data-nact-preview-focus]')
        if (focusTarget instanceof HTMLElement) focusTarget.focus({ preventScroll: true })
        const scrollTarget = document.querySelector('[data-nact-preview-scroll-target]')
        if (scrollTarget instanceof HTMLElement) scrollTarget.scrollIntoView({ block: 'center', inline: 'nearest' })
    }
    const schedule = () => {
        if (scheduled) return
        scheduled = true
        requestAnimationFrame(render)
    }
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', schedule, { once: true })
    else schedule()
    window.addEventListener('resize', schedule, { passive: true })
})()
`

async function setCookie(cdp, sessionId, name, value, origin, httpOnly = true) {
    const result = await cdp.send('Network.setCookie', {
        name,
        value,
        url: origin,
        httpOnly,
        sameSite: 'Lax'
    }, sessionId)
    assert(result.success, `Could not set ${name}`)
}

async function click(cdp, sessionId, selector) {
    await cdp.evaluate(sessionId, `(() => {
        const target = document.querySelector(${JSON.stringify(selector)})
        if (!target) throw new Error('Missing preview control: ' + ${JSON.stringify(selector)})
        target.click()
    })()`)
}

async function addVirtualAuthenticator(cdp, sessionId) {
    await cdp.send('WebAuthn.enable', { enableUI: false }, sessionId)
    await cdp.send('WebAuthn.addVirtualAuthenticator', {
        options: {
            protocol: 'ctap2',
            ctap2Version: 'ctap2_1',
            transport: 'internal',
            hasResidentKey: true,
            hasUserVerification: true,
            hasLargeBlob: false,
            automaticPresenceSimulation: true,
            isUserVerified: true
        }
    }, sessionId)
}

async function scrollIntoView(cdp, sessionId, selector, block = 'center') {
    await cdp.evaluate(sessionId, `(() => {
        const target = document.querySelector(${JSON.stringify(selector)})
        if (!target) throw new Error('Missing preview target: ' + ${JSON.stringify(selector)})
        target.scrollIntoView({ block: ${JSON.stringify(block)}, inline: 'nearest' })
    })()`)
}

const states = [
    {
        name: 'login-focused-input',
        description: 'Password login focus treatment.',
        path: '/login',
        authenticated: false,
        ready: "document.querySelector('.login-card input[autocomplete=\"username webauthn\"]') !== null",
        action: async (cdp, page) => cdp.evaluate(page.sessionId, "document.querySelector('.login-card input[autocomplete=\"username webauthn\"]').focus()"),
        final: "document.querySelector('.login-card .n-input:focus-within') !== null",
        target: '.login-card'
    },
    {
        name: 'login-passkey-mode',
        description: 'Passkey sign-in mode with the corner method switch.',
        path: '/login',
        authenticated: false,
        ready: "document.querySelector('.login-method-corner') !== null",
        action: async (cdp, page) => click(cdp, page.sessionId, '.login-method-corner'),
        final: "document.querySelector('.preferred-passkey-login') !== null",
        target: '.login-card'
    },
    {
        name: 'onboarding-consent',
        description: 'One-time post-password Passkey prompt without an alias field.',
        path: '/passkey-onboarding',
        ready: "document.body.innerText.includes('添加通行密钥')",
        target: '.passkey-onboarding-content'
    },
    {
        name: 'passkey-setup-waiting',
        description: 'Unified split-layout setup page waiting for email authorization.',
        path: '/passkey-setup',
        scripts: [`sessionStorage.setItem('nact.passkey.pending-authorization', JSON.stringify({ authorization_id: 'screenshot-authorization', continuation_token: 'screenshot-continuation', purpose: 'ADD', target_credential_row_ids: [] }))`],
        ready: "document.body.innerText.includes('等待邮箱验证')",
        target: '.waiting-state'
    },
    {
        name: 'passkey-setup-transferred',
        description: 'The initiating page stopped after the server transferred creation to the email-link browser.',
        path: '/passkey-setup',
        scenario: 'link-browser-transfer',
        scripts: [`sessionStorage.setItem('nact.passkey.pending-authorization', JSON.stringify({ authorization_id: 'screenshot-transferred', continuation_token: 'screenshot-continuation', purpose: 'ADD', target_credential_row_ids: [] }))`],
        ready: "document.querySelector('.passkey-flow-transferred') !== null",
        target: '.passkey-flow-transferred'
    },
    {
        name: 'email-inspect-confirmation',
        description: 'Non-consuming authorization inspection with request environment and absolute expiry.',
        path: `/account/passkey#token=${'SCREENSHOT_INSPECT'.padEnd(43, 'X')}&purpose=ADD`,
        ready: "document.querySelector('.passkey-authorization-form') !== null",
        target: '.passkey-authorization-form'
    },
    {
        name: 'same-context-confirmation',
        description: 'The email link recognizes the active initiating context and offers direct continuation without the cross-browser risk path.',
        path: `/account/passkey#token=${'SCREENSHOT_SAME_CONTEXT'.padEnd(43, 'X').slice(0, 43)}&purpose=ADD`,
        scenario: 'same-initiating-context',
        ready: "document.querySelector('.passkey-authorization-form') !== null",
        target: '.passkey-authorization-form'
    },
    {
        name: 'current-browser-risk',
        description: 'Risk acknowledgement before creating a Passkey on the email-link page.',
        path: `/account/passkey#token=${'SCREENSHOT_RISK'.padEnd(43, 'X')}&purpose=ADD`,
        ready: "document.querySelector('.passkey-authorization-form') !== null",
        action: async (cdp, page) => click(cdp, page.sessionId, '.passkey-current-browser-link'),
        final: "document.querySelector('.passkey-current-browser-dialog') !== null",
        target: '.passkey-current-browser-dialog',
    },
    {
        name: 'link-browser-starting',
        description: 'Verified link creating a Passkey in the email-link browser.',
        path: `/account/passkey#token=${'SCREENSHOT_START'.padEnd(43, 'X')}&purpose=ADD`,
        scripts: [pendingCreationScript],
        ready: "document.querySelector('.passkey-authorization-form') !== null",
        action: async (cdp, page) => {
            await click(cdp, page.sessionId, '.passkey-current-browser-link')
            await cdp.waitFor(page.sessionId, "document.querySelector('.passkey-current-browser-dialog') !== null")
            await click(cdp, page.sessionId, '.passkey-current-browser-dialog .n-checkbox')
            await click(cdp, page.sessionId, '.passkey-current-browser-dialog .dialog-actions button:last-child')
        },
        final: "document.querySelector('.passkey-email-starting') !== null",
        target: '.passkey-email-starting'
    },
    {
        name: 'same-context-starting',
        description: 'After explicit confirmation, the same initiating link page directly asks the device passkey manager to create the credential.',
        path: `/account/passkey#token=${'SCREENSHOT_SAME_START'.padEnd(43, 'X').slice(0, 43)}&purpose=ADD`,
        scenario: 'same-initiating-context',
        scripts: [pendingCreationScript],
        ready: "document.querySelector('.passkey-authorization-form') !== null",
        action: async (cdp, page) => click(cdp, page.sessionId, '.passkey-authorization-form button'),
        final: "document.querySelector('.passkey-email-starting') !== null",
        target: '.passkey-email-starting'
    },
    {
        name: 'initiating-browser-approved',
        description: 'Authorization handed back to the device that initiated the request.',
        path: `/account/passkey#token=${'SCREENSHOT_DIFFERENT'.padEnd(43, 'X')}&purpose=ADD`,
        ready: "document.querySelector('.passkey-authorization-form') !== null",
        action: async (cdp, page) => click(cdp, page.sessionId, '.passkey-authorization-form button'),
        final: "document.querySelector('.passkey-initiator-approved') !== null",
        target: '.passkey-initiator-approved'
    },
    {
        name: 'operation-success',
        description: 'Completed Passkey addition with the current sign-in preserved.',
        path: `/account/passkey#token=${'SCREENSHOT_SUCCESS'.padEnd(43, 'X')}&purpose=ADD`,
        scenario: 'same-initiating-context',
        virtualAuthenticator: true,
        ready: "document.querySelector('.passkey-authorization-form') !== null",
        action: async (cdp, page) => click(cdp, page.sessionId, '.passkey-authorization-form button'),
        final: "document.querySelector('.passkey-operation-success') !== null",
        target: '.passkey-operation-success'
    },
    {
        name: 'profile-inventory',
        description: 'Automatic device identifiers, optional notes, metadata, and actions.',
        path: '/profile?section=account',
        ready: "document.querySelectorAll('.passkey-item').length === 2",
        action: async (cdp, page) => scrollIntoView(cdp, page.sessionId, '.passkey-settings', 'start'),
        final: "document.querySelector('.passkey-item') !== null",
        target: '.passkey-item',
        scrollTarget: true
    },
    {
        name: 'profile-note-editor',
        description: 'Post-creation note editor.',
        path: '/profile?section=account',
        ready: "document.querySelectorAll('.passkey-item').length === 2",
        action: async (cdp, page) => {
            await scrollIntoView(cdp, page.sessionId, '.passkey-item', 'center')
            await click(cdp, page.sessionId, '.passkey-note-edit')
        },
        final: "document.querySelector('.passkey-note-device') !== null",
        target: '[role=dialog]',
    },
    {
        name: 'profile-stale-warning',
        description: '180-day inactivity warning.',
        path: '/profile?section=account',
        scenario: 'stale',
        ready: "document.querySelector('.passkey-stale-warning') !== null",
        action: async (cdp, page) => scrollIntoView(cdp, page.sessionId, '.passkey-stale-warning', 'center'),
        target: '.passkey-stale-warning',
        scrollTarget: true
    },
    {
        name: 'personal-information',
        description: 'Profile baseline.',
        path: '/profile?section=basic',
        ready: "document.querySelector('.profile-basic-form') !== null",
        target: '.profile-basic-form'
    },
    {
        name: 'notifications',
        description: 'Notification settings baseline.',
        path: '/profile?section=notifications',
        ready: "document.querySelector('.profile-notification-form') !== null",
        target: '.profile-notification-form'
    }
]

function serializeDocument(options, runtimeSource) {
    async function resourceDataUrl(url) {
        if (url.startsWith('data:')) return url
        const response = await fetch(url)
        if (!response.ok) throw new Error(`Could not inline ${url}: HTTP ${response.status}`)
        const bytes = new Uint8Array(await response.arrayBuffer())
        let binary = ''
        for (let offset = 0; offset < bytes.length; offset += 32768) {
            binary += String.fromCharCode(...bytes.subarray(offset, offset + 32768))
        }
        const contentType = (response.headers.get('content-type') || 'application/octet-stream').split(';')[0]
        return `data:${contentType};base64,${btoa(binary)}`
    }

    async function inlineCssUrls(source, baseUrl) {
        const matches = [...source.matchAll(/url\(\s*(['"]?)(.*?)\1\s*\)/giu)]
        if (!matches.length) return source
        let result = ''
        let cursor = 0
        for (const match of matches) {
            const raw = match[2].trim()
            result += source.slice(cursor, match.index)
            if (!raw || raw.startsWith('data:') || raw.startsWith('#')) {
                result += match[0]
            } else {
                result += `url("${await resourceDataUrl(new URL(raw, baseUrl).href)}")`
            }
            cursor = match.index + match[0].length
        }
        return result + source.slice(cursor)
    }

    return (async () => {
        const stylesheetLinks = [...document.querySelectorAll('link[rel~="stylesheet"]')]
        const stylesheets = []
        for (const link of stylesheetLinks) {
            const url = new URL(link.href)
            if (url.origin !== location.origin) throw new Error(`External stylesheet is not allowed: ${url.href}`)
            const response = await fetch(url.href)
            if (!response.ok) throw new Error(`Could not read stylesheet ${url.href}: HTTP ${response.status}`)
            stylesheets.push(await inlineCssUrls(await response.text(), url.href))
        }

        const liveTarget = document.querySelector(options.target)
        if (!liveTarget) throw new Error(`Missing fixture target ${options.target}`)
        liveTarget.setAttribute('data-nact-preview-clone-target', 'true')
        const liveFocus = document.activeElement instanceof HTMLElement
                && document.activeElement !== document.body
                && document.activeElement !== document.documentElement
            ? document.activeElement
            : null
        liveFocus?.setAttribute('data-nact-preview-clone-focus', 'true')
        const scrolledElements = [...document.querySelectorAll('*')].filter((element) => element.scrollTop !== 0 || element.scrollLeft !== 0)
        for (const element of scrolledElements) {
            element.setAttribute('data-nact-preview-scroll-top', String(element.scrollTop))
            element.setAttribute('data-nact-preview-scroll-left', String(element.scrollLeft))
        }
        const root = document.documentElement.cloneNode(true)
        liveTarget.removeAttribute('data-nact-preview-clone-target')
        liveFocus?.removeAttribute('data-nact-preview-clone-focus')
        for (const element of scrolledElements) {
            element.removeAttribute('data-nact-preview-scroll-top')
            element.removeAttribute('data-nact-preview-scroll-left')
        }
        const clonedStylesheetLinks = [...root.querySelectorAll('link[rel~="stylesheet"]')]
        for (let index = 0; index < clonedStylesheetLinks.length; index += 1) {
            const style = document.createElement('style')
            style.dataset.nactPreviewStylesheet = 'production-build'
            style.textContent = stylesheets[index]
            clonedStylesheetLinks[index].replaceWith(style)
        }

        root.querySelectorAll('style[data-nact-preview-capture-only]').forEach((style) => style.remove())
        for (const style of root.querySelectorAll('style')) {
            style.textContent = await inlineCssUrls(style.textContent || '', document.baseURI)
        }

        const liveInputs = [...document.querySelectorAll('input')]
        const cloneInputs = [...root.querySelectorAll('input')]
        for (let index = 0; index < liveInputs.length; index += 1) {
            const live = liveInputs[index]
            const clone = cloneInputs[index]
            if (live.type === 'checkbox' || live.type === 'radio') {
                clone.toggleAttribute('checked', live.checked)
                if (live.indeterminate) clone.dataset.nactPreviewIndeterminate = 'true'
            } else if (live.type !== 'file') {
                clone.setAttribute('value', live.value)
            }
        }

        const liveTextareas = [...document.querySelectorAll('textarea')]
        const cloneTextareas = [...root.querySelectorAll('textarea')]
        for (let index = 0; index < liveTextareas.length; index += 1) {
            cloneTextareas[index].textContent = liveTextareas[index].value
        }

        const liveSelects = [...document.querySelectorAll('select')]
        const cloneSelects = [...root.querySelectorAll('select')]
        for (let index = 0; index < liveSelects.length; index += 1) {
            const liveOptions = [...liveSelects[index].options]
            const cloneOptions = [...cloneSelects[index].options]
            for (let optionIndex = 0; optionIndex < liveOptions.length; optionIndex += 1) {
                cloneOptions[optionIndex].toggleAttribute('selected', liveOptions[optionIndex].selected)
            }
        }

        const cloneFocus = root.querySelector('[data-nact-preview-clone-focus]')
        if (cloneFocus) {
            cloneFocus.removeAttribute('data-nact-preview-clone-focus')
            cloneFocus.setAttribute('autofocus', '')
            cloneFocus.dataset.nactPreviewFocus = 'true'
        }
        const cloneTarget = root.querySelector('[data-nact-preview-clone-target]')
        if (!cloneTarget) throw new Error(`Could not clone fixture target ${options.target}`)
        cloneTarget.removeAttribute('data-nact-preview-clone-target')
        cloneTarget.dataset.nactPreviewTarget = options.stateName
        if (options.scrollTarget) cloneTarget.dataset.nactPreviewScrollTarget = 'true'

        root.querySelectorAll('canvas.login-nest-field').forEach((canvas) => {
            for (const attribute of ['width', 'height', 'data-points', 'data-links', 'data-pointer-links', 'data-frame', 'data-motion', 'data-state']) {
                canvas.removeAttribute(attribute)
            }
        })

        const liveImages = [...document.querySelectorAll('img')]
        const cloneImages = [...root.querySelectorAll('img')]
        for (let index = 0; index < liveImages.length; index += 1) {
            const source = liveImages[index].currentSrc || liveImages[index].src
            if (source) cloneImages[index].setAttribute('src', await resourceDataUrl(source))
            cloneImages[index].removeAttribute('srcset')
        }

        root.querySelectorAll('script').forEach((script) => script.remove())
        root.querySelectorAll('link[href]').forEach((link) => {
            if (link.getAttribute('rel') === 'icon' && link.getAttribute('href')?.startsWith('data:')) return
            link.remove()
        })
        root.querySelectorAll('a').forEach((anchor) => {
            anchor.removeAttribute('href')
            anchor.removeAttribute('target')
            anchor.removeAttribute('ping')
        })
        root.querySelectorAll('form').forEach((form) => {
            form.removeAttribute('action')
            form.removeAttribute('method')
            form.removeAttribute('target')
            form.dataset.nactPreviewInert = 'true'
        })
        root.querySelectorAll('button').forEach((button) => {
            button.setAttribute('type', 'button')
            button.removeAttribute('formaction')
        })
        root.querySelectorAll('input[formaction]').forEach((input) => input.removeAttribute('formaction'))
        root.querySelectorAll('[srcset]').forEach((element) => element.removeAttribute('srcset'))
        root.querySelectorAll('iframe,object,embed').forEach((element) => element.remove())

        const head = root.querySelector('head')
        const metadata = document.createElement('meta')
        metadata.name = 'nact-review-fixture'
        metadata.content = `deterministic:${options.stateName}`
        head.append(metadata)
        head.append(document.createComment(` NACT deterministic review fixture: ${options.stateName}; generated from the production-rendered DOM. `))

        const runtime = document.createElement('script')
        runtime.dataset.nactPreviewRuntime = 'standalone'
        runtime.textContent = runtimeSource
        root.querySelector('body').append(runtime)
        return `<!doctype html>\n${root.outerHTML}\n`
    })()
}

async function clearRegularFiles(directory) {
    await mkdir(directory, { recursive: true })
    const entries = await readdir(directory, { withFileTypes: true })
    for (const entry of entries) {
        if (entry.isFile()) await unlink(join(directory, entry.name))
    }
}

function readme() {
    const stateLines = states.map((state) => `- [\`${state.name}.html\`](./${state.name}.html): ${state.description}`)
    return `# Passkey Flow HTML Previews

This directory contains deterministic, production-rendered UI fixtures. Each responsive HTML document is self-contained: open it directly with \`file://\` at desktop or mobile width. The files contain reserved fixture data only and make no application, asset, or network requests.

## States

${stateLines.join('\n')}

## Mail Previews

- [Passkey authorization mail](../../mail-template-previews/passkey-add-zh.html)
- [All production mail templates](../../邮件模板示例.md)

## Regeneration

\`\`\`bash
cd frontend
npm run build
npm run previews:passkey-flow
\`\`\`

The generator clears stale regular files, renders all ${states.length} production states against its local fixture API, serializes live control state and CSS, and writes the standalone HTML files.
`
}

async function renderStates(cdp, origin) {
    for (const state of states) {
        const page = await cdp.createPage({
            width: 1440,
            height: 1000,
            mobile: false,
            scripts: [stablePageScript, ...(state.scripts || [])]
        })
        try {
            await cdp.send('Emulation.setTimezoneOverride', { timezoneId: 'Asia/Shanghai' }, page.sessionId)
            if (state.authenticated !== false) await setCookie(cdp, page.sessionId, 'NACT_SESSION', 'screenshot-session', origin)
            if (state.scenario) await setCookie(cdp, page.sessionId, 'NACT_CAPTURE_SCENARIO', state.scenario, origin)
            if (state.virtualAuthenticator) await addVirtualAuthenticator(cdp, page.sessionId)
            await cdp.navigate(page.sessionId, `${origin}${state.path}`)
            await cdp.waitFor(page.sessionId, state.ready)
            if (state.action) await state.action(cdp, page)
            if (state.final) await cdp.waitFor(page.sessionId, state.final)
            await new Promise((resolveDelay) => setTimeout(resolveDelay, 80))
            const serialized = await cdp.evaluate(
                page.sessionId,
                `(${serializeDocument.toString()})(${JSON.stringify({
                    stateName: state.name,
                    target: state.target,
                    scrollTarget: Boolean(state.scrollTarget)
                })}, ${JSON.stringify(standaloneRuntime)})`
            )
            const html = serialized.replace(/[ \t]+$/gmu, '')
            await writeFile(join(outputDirectory, `${state.name}.html`), html, 'utf8')
        } finally {
            await cdp.closePage(page)
        }
    }
    await writeFile(join(outputDirectory, 'README.md'), readme(), 'utf8')
}

await clearRegularFiles(outputDirectory)
await new Promise((resolveListen) => server.listen(0, '127.0.0.1', resolveListen))
const address = server.address()
const origin = `http://localhost:${address.port}`
let cdp
try {
    cdp = await createCdpHarness()
    await renderStates(cdp, origin)
    console.log(`Generated ${states.length} standalone passkey-flow HTML previews in ${outputDirectory}`)
} finally {
    if (cdp) await cdp.close()
    await new Promise((resolveClose) => server.close(resolveClose))
}
