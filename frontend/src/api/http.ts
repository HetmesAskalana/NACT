import { apiErrorMessage, t } from '../i18n'

export class ApiError extends Error {
    readonly code: string
    readonly status: number

    constructor(code: string, status: number) {
        super(apiErrorMessage(code, status))
        this.name = 'ApiError'
        this.code = code
        this.status = status
    }
}

let unauthorizedHandler: (() => void) | null = null
let sessionRevision = 0

export function currentSessionRevision() {
    return sessionRevision
}

export function advanceSessionRevision() {
    return ++sessionRevision
}

export function setUnauthorizedHandler(handler: () => void) {
    unauthorizedHandler = handler
}

export async function api<T>(path: string, options: RequestInit = {}): Promise<T> {
    const revision = currentSessionRevision()
    const headers = new Headers(options.headers)
    if (options.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json')
    let res: Response
    try {
        res = await fetch(`/api${path}`, { ...options, headers, credentials: 'include' })
    } catch (error) {
        if ((error as { name?: string } | null)?.name === 'AbortError') throw error
        throw new Error(t('error.network'))
    }
    const text = await res.text()
    let data: any = null
    if (text) {
        try {
            data = JSON.parse(text)
        } catch {
            if (res.ok) throw new Error(t('error.invalidResponse'))
        }
    }
    if (!res.ok) {
        const code = String(data?.code || '')
        if (res.status === 401 && code === 'UNAUTHORIZED' && revision === currentSessionRevision()) unauthorizedHandler?.()
        throw new ApiError(code, res.status)
    }
    return data
}

export async function download(path: string, fallbackName = 'download', options: RequestInit = {}) {
    const revision = currentSessionRevision()
    let res: Response
    try {
        res = await fetch(`/api${path}`, { ...options, credentials: 'include' })
    } catch {
        throw new Error(t('error.network'))
    }
    if (!res.ok) {
        let code = ''
        try {
            code = String((await res.json())?.code || '')
        } catch {
        }
        if (res.status === 401 && code === 'UNAUTHORIZED' && revision === currentSessionRevision()) unauthorizedHandler?.()
        throw new ApiError(code, res.status)
    }
    const blob = await res.blob()
    const disposition = res.headers.get('Content-Disposition') || ''
    const match = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(disposition)
    const filename = match ? decodeURIComponent(match[1]) : fallbackName
    const url = URL.createObjectURL(blob)
    const anchor = document.createElement('a')
    anchor.href = url
    anchor.download = filename
    document.body.appendChild(anchor)
    anchor.click()
    anchor.remove()
    URL.revokeObjectURL(url)
}
