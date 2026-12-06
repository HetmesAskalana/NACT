import { api } from './api/http'
import { markPasskeyPreferred } from './browserPreferences'
import { t } from './i18n'

export type PasskeyPurpose = 'ADD' | 'DELETE'
export type PasskeyChangePurpose = 'ADD' | 'DELETE'
export type PasskeyCompletionTarget =
    | 'INITIATING_BROWSER'
    | 'LINK_BROWSER'
    | 'LINK_PAGE_FOR_INITIATING_BROWSER'
export type PasskeyAuthorizationId = string | number

export interface PasskeyCredential {
    id: number
    device_identifier: string
    note: string | null
    transports: string | string[] | null
    backup_eligible: boolean
    backup_state: boolean
    discoverable: boolean
    status: string
    created_at: string
    last_used_at: string | null
    last_activity_at: string
    inactive_180_days: boolean
}

export interface PasskeyInventory {
    enabled: boolean
    max_credentials: number
    inactivity_threshold_days: number
    credentials: PasskeyCredential[]
}

export interface PasskeyNoteUpdate {
    ok: boolean
    note: string | null
}

export interface PasskeyMutationResult {
    ok: true
    sessions_revoked: boolean
    fresh_login_required: boolean
}

export interface PasskeyCapabilities {
    enabled: boolean
}

export interface PasskeyAuthorizationDetails {
    purpose: PasskeyPurpose
    target_credentials: PasskeyAuthorizationTarget[]
    new_device_identifier: string | null
    request_device: string
    request_browser: string
    request_platform: string
    request_ip: string
    requested_at: string
    expires_at: string
    same_initiating_context?: boolean
}

export interface PasskeyAuthorizationTarget {
    device_identifier: string
}

export interface PasskeyAuthorizationIssue {
    ok: boolean
    authorization_id: PasskeyAuthorizationId
    continuation_token: string
    expires_at: string
    expires_minutes: number
}

export interface PasskeyAuthorizationStatus {
    status: string
    purpose: PasskeyPurpose
    continue_here: boolean
    cancel_here: boolean
    expires_at: string
}

export interface PasskeyAuthorizationVerification extends PasskeyAuthorizationDetails {
    continue_here: boolean
    continuation_token?: string
}

export interface ContinuedPasskeyAuthorization extends PasskeyAuthorizationDetails {
    continuation_token: string
}

export interface PendingPasskeyAuthorization {
    authorization_id: PasskeyAuthorizationId
    continuation_token: string
    purpose: PasskeyChangePurpose
    target_credential_row_ids: number[]
}

interface Ceremony {
    ceremony_id: string
    publicKey: Record<string, unknown>
}

let capturedAuthorizationLink: { token: string; purpose: PasskeyPurpose | null } | null = null
const pendingAuthorizationStorageKey = 'nact.passkey.pending-authorization'

function decodeBase64url(value: string) {
    const base64 = value.replaceAll('-', '+').replaceAll('_', '/')
        + '='.repeat((4 - value.length % 4) % 4)
    const bytes = Uint8Array.from(atob(base64), (character) => character.charCodeAt(0))
    return bytes.buffer
}

function encodeBase64url(value: ArrayBuffer | ArrayBufferView<ArrayBufferLike>) {
    const bytes = ArrayBuffer.isView(value)
        ? new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
        : new Uint8Array(value)
    let binary = ''
    for (const byte of bytes) binary += String.fromCharCode(byte)
    return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/u, '')
}

function webAuthnJsonValue(value: unknown): unknown {
    if (value instanceof ArrayBuffer || ArrayBuffer.isView(value)) {
        return encodeBase64url(value)
    }
    if (Array.isArray(value)) return value.map(webAuthnJsonValue)
    if (value && typeof value === 'object') {
        return Object.fromEntries(Object.entries(value).map(([key, item]) => [
            key,
            webAuthnJsonValue(item)
        ]))
    }
    return value
}

function decodeDescriptors(value: unknown) {
    if (!Array.isArray(value)) return undefined
    return value.map((descriptor) => {
        const item = descriptor as Record<string, unknown>
        return {
            ...item,
            id: decodeBase64url(String(item.id || ''))
        }
    })
}

function requestOptions(value: Record<string, unknown>) {
    const nativeParser = (PublicKeyCredential as any).parseRequestOptionsFromJSON
    if (typeof nativeParser === 'function') return nativeParser.call(PublicKeyCredential, value)
    return {
        ...value,
        challenge: decodeBase64url(String(value.challenge || '')),
        ...(value.allowCredentials
            ? { allowCredentials: decodeDescriptors(value.allowCredentials) }
            : {})
    } as PublicKeyCredentialRequestOptions
}

function creationOptions(value: Record<string, unknown>) {
    const nativeParser = (PublicKeyCredential as any).parseCreationOptionsFromJSON
    if (typeof nativeParser === 'function') return nativeParser.call(PublicKeyCredential, value)
    const user = value.user as Record<string, unknown>
    return {
        ...value,
        challenge: decodeBase64url(String(value.challenge || '')),
        user: {
            ...user,
            id: decodeBase64url(String(user?.id || ''))
        },
        ...(value.excludeCredentials
            ? { excludeCredentials: decodeDescriptors(value.excludeCredentials) }
            : {})
    } as PublicKeyCredentialCreationOptions
}

function validateCeremony(ceremony: Ceremony) {
    if (!ceremony?.ceremony_id
            || !ceremony.publicKey
            || typeof ceremony.publicKey !== 'object'
            || 'publicKey' in ceremony.publicKey) {
        throw new Error(t('error.invalidResponse'))
    }
    return ceremony
}

function responseMethod<T>(response: AuthenticatorResponse, name: string) {
    const method = (response as unknown as Record<string, unknown>)[name]
    return typeof method === 'function'
        ? (method as () => T).call(response)
        : undefined
}

function fallbackCredentialJson(credential: PublicKeyCredential) {
    const response = credential.response
    const result: Record<string, unknown> = {
        id: credential.id,
        rawId: encodeBase64url(credential.rawId),
        type: credential.type,
        authenticatorAttachment: credential.authenticatorAttachment ?? null,
        clientExtensionResults: webAuthnJsonValue(credential.getClientExtensionResults())
    }
    if ('attestationObject' in response) {
        const attestation = response as AuthenticatorAttestationResponse
        const authenticatorData = responseMethod<ArrayBuffer>(response, 'getAuthenticatorData')
        const publicKey = responseMethod<ArrayBuffer | null>(response, 'getPublicKey')
        const publicKeyAlgorithm = responseMethod<number>(response, 'getPublicKeyAlgorithm')
        const transports = responseMethod<string[]>(response, 'getTransports') || []
        result.response = {
            attestationObject: encodeBase64url(attestation.attestationObject),
            clientDataJSON: encodeBase64url(attestation.clientDataJSON),
            ...(authenticatorData
                ? { authenticatorData: encodeBase64url(authenticatorData) }
                : {}),
            ...(publicKey ? { publicKey: encodeBase64url(publicKey) } : {}),
            ...(publicKeyAlgorithm === undefined ? {} : { publicKeyAlgorithm }),
            transports
        }
    } else if ('authenticatorData' in response && 'signature' in response) {
        const assertion = response as AuthenticatorAssertionResponse
        result.response = {
            authenticatorData: encodeBase64url(assertion.authenticatorData),
            clientDataJSON: encodeBase64url(assertion.clientDataJSON),
            signature: encodeBase64url(assertion.signature),
            userHandle: assertion.userHandle ? encodeBase64url(assertion.userHandle) : null
        }
    } else {
        throw new Error(t('error.invalidResponse'))
    }
    return result
}

function validNativeCredentialJson(value: unknown) {
    if (!value || typeof value !== 'object') return false
    const credential = value as Record<string, unknown>
    const response = credential.response as Record<string, unknown> | null
    if (!response || typeof response !== 'object') return false
    const encoded = (item: unknown) => typeof item === 'string'
        && item.length > 0
        && /^[A-Za-z0-9_-]+$/u.test(item)
    if (typeof credential.id !== 'string'
            || credential.type !== 'public-key'
            || !encoded(credential.rawId)
            || !encoded(response.clientDataJSON)) return false
    return 'attestationObject' in response
        ? encoded(response.attestationObject)
        : encoded(response.authenticatorData) && encoded(response.signature)
}

function serializeCredential(credential: PublicKeyCredential) {
    const nativeSerializer = (credential as PublicKeyCredential & {
        toJSON?: () => unknown
    }).toJSON
    if (typeof nativeSerializer === 'function') {
        const nativeJson = nativeSerializer.call(credential)
        if (validNativeCredentialJson(nativeJson)) return JSON.stringify(nativeJson)
    }
    return JSON.stringify(fallbackCredentialJson(credential))
}

export function capturePasskeyAuthorizationFragment() {
    if (window.location.pathname !== '/account/passkey' || !window.location.hash) return
    const fragment = new URLSearchParams(window.location.hash.slice(1))
    const rawPurpose = fragment.get('purpose')?.trim().toUpperCase() || ''
    const purposes: PasskeyPurpose[] = ['ADD', 'DELETE']
    capturedAuthorizationLink = {
        token: fragment.get('token')?.trim() || '',
        purpose: purposes.includes(rawPurpose as PasskeyPurpose)
            ? rawPurpose as PasskeyPurpose
            : null
    }
    window.history.replaceState(
        window.history.state,
        document.title,
        `${window.location.pathname}${window.location.search}`
    )
}

export function takePasskeyAuthorizationLink() {
    const link = capturedAuthorizationLink
    capturedAuthorizationLink = null
    return link
}

export function passkeysSupported() {
    return window.isSecureContext
        && typeof window.PublicKeyCredential !== 'undefined'
        && Boolean(navigator.credentials)
}

export async function loadPasskeyCapabilities(signal?: AbortSignal) {
    const capabilities = await api<PasskeyCapabilities>('/auth/passkeys/capabilities', {
        signal,
        cache: 'no-store'
    })
    if (!capabilities || typeof capabilities.enabled !== 'boolean') {
        throw new Error(t('error.invalidResponse'))
    }
    return { enabled: capabilities.enabled }
}

export async function conditionalPasskeysAvailable() {
    if (!passkeysSupported()) return false
    const capability = (PublicKeyCredential as any).isConditionalMediationAvailable
    return typeof capability === 'function' && await capability.call(PublicKeyCredential)
}

export function isPasskeyCancellation(error: unknown) {
    const name = (error as { name?: string } | null)?.name
    return name === 'AbortError' || name === 'NotAllowedError'
}

export function isPasskeyFeatureDisabled(error: unknown) {
    const code = (error as { code?: string } | null)?.code
    return code === 'PASSKEY_DISABLED' || code === 'INVALID_ORIGIN'
}

async function assertion(
    optionsPath: string,
    finishPath: string,
    signal: AbortSignal,
    mediation?: CredentialMediationRequirement
) {
    const ceremony = validateCeremony(await api<Ceremony>(optionsPath, { method: 'POST', signal }))
    signal.throwIfAborted()
    const credential = await navigator.credentials.get({
        publicKey: requestOptions(ceremony.publicKey),
        signal,
        ...(mediation ? { mediation } : {})
    }) as PublicKeyCredential | null
    if (!credential) throw new DOMException('No passkey was selected.', 'NotAllowedError')
    signal.throwIfAborted()
    return api(finishPath, {
        method: 'POST',
        signal,
        body: JSON.stringify({
            ceremony_id: ceremony.ceremony_id,
            credential: serializeCredential(credential)
        })
    })
}

export async function explicitPasskeyLogin(signal: AbortSignal) {
    const result = await assertion('/auth/passkeys/login/options', '/auth/passkeys/login/finish', signal)
    markPasskeyPreferred()
    return result
}

export async function conditionalPasskeyLogin(signal: AbortSignal) {
    const result = await assertion(
        '/auth/passkeys/login/options',
        '/auth/passkeys/login/finish',
        signal,
        'conditional'
    )
    markPasskeyPreferred()
    return result
}

export async function createPasskey(
    purpose: 'ADD',
    continuationToken: string,
    signal: AbortSignal
) {
    const deviceHeaders = await clientDeviceHeaders()
    const ceremony = validateCeremony(await api<Ceremony>('/auth/passkeys/registration/options', {
        method: 'POST',
        signal,
        headers: { ...continuationHeaders(continuationToken), ...deviceHeaders },
        body: JSON.stringify({ purpose })
    }))
    signal.throwIfAborted()
    const credential = await navigator.credentials.create({
        publicKey: creationOptions(ceremony.publicKey),
        signal
    }) as PublicKeyCredential | null
    if (!credential) throw new DOMException('No passkey was created.', 'NotAllowedError')
    signal.throwIfAborted()
    const result = await api<PasskeyMutationResult>('/auth/passkeys/registration/finish', {
        method: 'POST',
        signal,
        headers: continuationHeaders(continuationToken),
        body: JSON.stringify({
            ceremony_id: ceremony.ceremony_id,
            credential: serializeCredential(credential)
        })
    })
    markPasskeyPreferred()
    return result
}

export async function requestPasskeyAuthorization(
    purpose: PasskeyChangePurpose,
    credentialRowIds: number[] = []
) {
    if (!validCredentialRowIds(credentialRowIds, purpose === 'ADD')) {
        throw new Error(t('error.invalidResponse'))
    }
    const headers = await clientDeviceHeaders()
    return api<PasskeyAuthorizationIssue>('/auth/passkeys/authorization', {
        method: 'POST',
        headers,
        body: JSON.stringify({
            purpose,
            ...(purpose === 'DELETE' ? { credential_row_ids: credentialRowIds } : {})
        })
    })
}

export function inspectPasskeyAuthorization(emailToken: string, purpose: PasskeyPurpose) {
    return api<PasskeyAuthorizationDetails>('/auth/passkeys/authorization/inspect', {
        method: 'POST',
        body: JSON.stringify({ email_token: emailToken, purpose })
    })
}

export function verifyPasskeyAuthorization(
    emailToken: string,
    purpose: PasskeyPurpose,
    completionTarget: PasskeyCompletionTarget
) {
    return api<PasskeyAuthorizationVerification>('/auth/passkeys/authorization/verify', {
        method: 'POST',
        body: JSON.stringify({
            email_token: emailToken,
            purpose,
            completion_target: completionTarget
        })
    })
}

export function loadPasskeyAuthorizationStatus(authorizationId: PasskeyAuthorizationId) {
    return api<PasskeyAuthorizationStatus>('/auth/passkeys/authorization/status', {
        method: 'POST',
        cache: 'no-store',
        body: JSON.stringify({ authorization_id: authorizationId })
    })
}

export function continuePasskeyAuthorization(
    authorizationId: PasskeyAuthorizationId,
    continuationToken: string
) {
    return api<ContinuedPasskeyAuthorization>('/auth/passkeys/authorization/continue', {
        method: 'POST',
        body: JSON.stringify({
            authorization_id: authorizationId,
            continuation_token: continuationToken
        })
    })
}

export function deletePasskeys(continuationToken: string, signal?: AbortSignal) {
    return api<PasskeyMutationResult>('/auth/passkeys', {
        method: 'DELETE',
        signal,
        headers: continuationHeaders(continuationToken)
    })
}

export function loadPasskeyInventory() {
    return api<PasskeyInventory>('/auth/passkeys')
}

export function updatePasskeyNote(credentialRowId: number, note: string | null) {
    return api<PasskeyNoteUpdate>(`/auth/passkeys/${credentialRowId}/note`, {
        method: 'PUT',
        body: JSON.stringify({ note })
    })
}

export async function runAuthorizedPasskeyMutation(
    authorization: {
        purpose: PasskeyPurpose
        target_credential_row_ids: number[]
        continuation_token: string
    },
    signal: AbortSignal
) {
    let result: PasskeyMutationResult
    if (authorization.purpose === 'DELETE') {
        if (!validCredentialRowIds(authorization.target_credential_row_ids, false)) {
            throw new Error(t('error.invalidResponse'))
        }
        result = await deletePasskeys(authorization.continuation_token, signal)
    } else {
        result = await createPasskey(authorization.purpose, authorization.continuation_token, signal)
    }
    if (result?.ok !== true
            || typeof result.sessions_revoked !== 'boolean'
            || typeof result.fresh_login_required !== 'boolean'
            || result.fresh_login_required && !result.sessions_revoked) {
        throw new Error(t('error.invalidResponse'))
    }
    return result
}

export function persistPendingPasskeyAuthorization(
    issued: PasskeyAuthorizationIssue,
    purpose: PasskeyChangePurpose,
    targetCredentialRowIds: number[] = []
) {
    if (!validAuthorizationId(issued.authorization_id)
            || !validContinuationToken(issued.continuation_token)
            || !validCredentialRowIds(targetCredentialRowIds, purpose === 'ADD')) {
        throw new Error(t('error.invalidResponse'))
    }
    const pending: PendingPasskeyAuthorization = {
        authorization_id: issued.authorization_id,
        continuation_token: issued.continuation_token,
        purpose,
        target_credential_row_ids: [...targetCredentialRowIds].sort((left, right) => left - right)
    }
    window.sessionStorage.setItem(pendingAuthorizationStorageKey, JSON.stringify(pending))
    return pending
}

export function replacePendingPasskeyContinuationToken(
    pending: PendingPasskeyAuthorization,
    continuationToken: string
) {
    if (!validContinuationToken(continuationToken)) {
        throw new Error(t('error.invalidResponse'))
    }
    const continued = { ...pending, continuation_token: continuationToken }
    window.sessionStorage.setItem(pendingAuthorizationStorageKey, JSON.stringify(continued))
    return continued
}

export function loadPendingPasskeyAuthorization() {
    let parsed: unknown
    try {
        const stored = window.sessionStorage.getItem(pendingAuthorizationStorageKey)
        if (!stored) return null
        parsed = JSON.parse(stored)
    } catch {
        return null
    }
    const value = parsed as Partial<PendingPasskeyAuthorization> | null
    const purposes: PasskeyChangePurpose[] = ['ADD', 'DELETE']
    const targets = value?.target_credential_row_ids
    if (!value
            || !validAuthorizationId(value.authorization_id)
            || !validContinuationToken(value.continuation_token)
            || !purposes.includes(value.purpose as PasskeyChangePurpose)
            || !validCredentialRowIds(targets, value.purpose === 'ADD')) {
        clearPendingPasskeyAuthorization()
        return null
    }
    return value as PendingPasskeyAuthorization
}

function validCredentialRowIds(value: unknown, allowEmpty: boolean) {
    if (!Array.isArray(value) || (!allowEmpty && value.length === 0)) return false
    if (allowEmpty && value.length !== 0) return false
    if (!value.every((item) => Number.isSafeInteger(item) && Number(item) > 0)) return false
    const sorted = [...value].sort((left, right) => Number(left) - Number(right))
    return new Set(sorted).size === sorted.length
        && sorted.every((item, index) => item === value[index])
}

export function clearPendingPasskeyAuthorization() {
    try {
        window.sessionStorage.removeItem(pendingAuthorizationStorageKey)
    } catch {
    }
}

function continuationHeaders(continuationToken: string) {
    if (!validContinuationToken(continuationToken)) {
        throw new Error(t('error.invalidResponse'))
    }
    return { 'X-NACT-Passkey-Continuation': continuationToken }
}

async function clientDeviceHeaders() {
    const headers: Record<string, string> = {}
    const deviceClass = browserDeviceClass()
    if (deviceClass) headers['X-NACT-Device-Class'] = deviceClass
    const userAgentData = (navigator as any).userAgentData
    if (typeof userAgentData?.getHighEntropyValues === 'function') {
        try {
            const hints = await userAgentData.getHighEntropyValues(['model', 'platformVersion'])
            const model = safeDeviceHint(hints?.model)
            if (model) headers['X-NACT-Device-Model'] = model
            const platformVersion = safePlatformVersion(hints?.platformVersion)
            if (platformVersion) headers['X-NACT-Platform-Version'] = platformVersion
        } catch {
        }
    }
    return headers
}

function browserDeviceClass() {
    const platform = String(navigator.platform || '')
    const userAgent = String(navigator.userAgent || '')
    if (platform === 'MacIntel' && navigator.maxTouchPoints > 1) return 'iPad'
    if (/iPad/u.test(userAgent)) return 'iPad'
    if (/iPhone/u.test(userAgent)) return 'iPhone'
    if (/Android/u.test(userAgent)) return 'Android'
    if (/CrOS/u.test(userAgent)) return 'ChromeOS'
    if (/Mac/u.test(platform) || /Macintosh/u.test(userAgent)) return 'macOS'
    if (/Win/u.test(platform) || /Windows/u.test(userAgent)) return 'Windows'
    if (/Linux/u.test(platform) || /Linux/u.test(userAgent)) return 'Linux'
    return ''
}

function safeDeviceHint(value: unknown) {
    if (typeof value !== 'string') return ''
    const normalized = value.replace(/[\u0000-\u001f\u007f]/gu, '').trim().replace(/\s+/gu, ' ')
    if (!normalized || normalized === '0' || /^unknown$/iu.test(normalized)) return ''
    return normalized.slice(0, 80)
}

function safePlatformVersion(value: unknown) {
    if (typeof value !== 'string') return ''
    const normalized = value.trim()
    return /^[0-9]+(?:\.[0-9]+){0,3}$/u.test(normalized) ? normalized.slice(0, 32) : ''
}

function validAuthorizationId(value: unknown): value is PasskeyAuthorizationId {
    return typeof value === 'string'
        ? value.trim().length > 0
        : typeof value === 'number' && Number.isSafeInteger(value) && value > 0
}

function validContinuationToken(value: unknown): value is string {
    return typeof value === 'string' && value.trim().length > 0
}
