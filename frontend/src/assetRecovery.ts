import { t } from './i18n'

const recoveryQuery = '__nact_reload'
const retryWindowMs = 60_000
let recoveryInProgress = false

function recoveryUrl(timestamp = Date.now()) {
    const url = new URL(window.location.href)
    url.searchParams.set(recoveryQuery, String(timestamp))
    return url
}

function previousAttempt() {
    const value = Number(new URL(window.location.href).searchParams.get(recoveryQuery))
    return Number.isFinite(value) ? value : 0
}

function showRecoveryPage() {
    const root = document.getElementById('app')
    if (!root) return

    const page = document.createElement('main')
    page.className = 'asset-recovery-page'
    page.setAttribute('role', 'alert')

    const panel = document.createElement('section')
    panel.className = 'asset-recovery-panel'

    const brand = document.createElement('strong')
    brand.className = 'asset-recovery-brand'
    brand.textContent = 'NACT'

    const title = document.createElement('h1')
    title.textContent = t('app.assetRecoveryTitle')

    const description = document.createElement('p')
    description.textContent = t('app.assetRecoveryDescription')

    const button = document.createElement('button')
    button.type = 'button'
    button.textContent = t('common.refresh')
    button.addEventListener('click', () => window.location.replace(recoveryUrl().toString()))

    panel.append(brand, title, description, button)
    page.append(panel)
    root.replaceChildren(page)
}

function handlePreloadError(event: Event) {
    event.preventDefault()
    if (recoveryInProgress) return
    recoveryInProgress = true

    const attemptedAt = previousAttempt()
    if (!attemptedAt || Date.now() - attemptedAt > retryWindowMs) {
        window.location.replace(recoveryUrl().toString())
        return
    }
    showRecoveryPage()
}

export function installAssetRecovery() {
    window.addEventListener('vite:preloadError', handlePreloadError)
}

export function completeAssetRecovery() {
    recoveryInProgress = false
    const url = new URL(window.location.href)
    if (!url.searchParams.has(recoveryQuery)) return
    url.searchParams.delete(recoveryQuery)
    window.history.replaceState(window.history.state, '', url.toString())
}
