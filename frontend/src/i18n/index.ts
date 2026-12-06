import { computed, readonly, ref } from 'vue'
import { localeConfigs } from './locales'
import { labelGroups } from './locales/types'

export type Locale = keyof typeof localeConfigs
export type MessageKey = keyof (typeof localeConfigs)['zh']['messages']

const storageKey = 'nact.locale'

function assertSameKeys(reference: Record<string, unknown>, candidate: Record<string, unknown>, context: string) {
    const referenceKeys = Object.keys(reference).sort()
    const candidateKeys = Object.keys(candidate).sort()
    const missing = referenceKeys.filter((key) => !candidateKeys.includes(key))
    const extra = candidateKeys.filter((key) => !referenceKeys.includes(key))
    if (missing.length || extra.length) {
        throw new Error(
            `[NACT i18n] ${context} does not match the base locale. Missing: ${missing.join(', ') || 'none'}; extra: ${extra.join(', ') || 'none'}.`
        )
    }
}

function validateLocaleConfigs() {
    const base = localeConfigs.zh
    for (const [registeredCode, config] of Object.entries(localeConfigs)) {
        if (config.code !== registeredCode) {
            throw new Error(`[NACT i18n] Locale ${registeredCode} declares code ${config.code}.`)
        }
        assertSameKeys(base.messages, config.messages, `${registeredCode}.messages`)
        assertSameKeys(base.apiErrors, config.apiErrors, `${registeredCode}.apiErrors`)
        assertSameKeys(base.labels, config.labels, `${registeredCode}.labels`)
        for (const group of labelGroups) {
            assertSameKeys(base.labels[group], config.labels[group], `${registeredCode}.labels.${group}`)
        }
    }
}

validateLocaleConfigs()

function isLocale(value: unknown): value is Locale {
    return typeof value === 'string' && Object.prototype.hasOwnProperty.call(localeConfigs, value)
}

function initialLocale(): Locale {
    try {
        const stored = window.localStorage.getItem(storageKey)
        if (isLocale(stored)) return stored
    } catch {
    }
    for (const preferred of window.navigator.languages || [window.navigator.language]) {
        const normalized = String(preferred || '').toLowerCase()
        const matched = Object.entries(localeConfigs).find(
            ([code, config]) => normalized === code || normalized.startsWith(`${code}-`) || normalized === config.htmlLang.toLowerCase()
        )
        if (matched) return matched[0] as Locale
    }
    return 'en'
}

const currentLocale = ref<Locale>(initialLocale())

export const locale = readonly(currentLocale)
export const activeLocaleConfig = computed(() => localeConfigs[currentLocale.value])
export const localeTag = computed(() => activeLocaleConfig.value.htmlLang)
export const localeOptions = computed(() =>
    Object.entries(localeConfigs).map(([value, config]) => ({
        value: value as Locale,
        label: config.nativeName
    }))
)

function applyDocumentLanguage(value: Locale) {
    document.documentElement.lang = localeConfigs[value].htmlLang
}

applyDocumentLanguage(currentLocale.value)

export function translateForLocale(
    target: Locale,
    key: MessageKey,
    params: Record<string, string | number> = {}
) {
    const valueForLocale = localeConfigs[target].messages[key]
    if (valueForLocale === undefined) {
        throw new Error(`[NACT i18n] Missing ${target}.messages.${String(key)}.`)
    }
    let value: string = valueForLocale
    for (const [name, replacement] of Object.entries(params)) {
        value = value.replaceAll(`{${name}}`, String(replacement))
    }
    return value
}

export function t(key: MessageKey, params: Record<string, string | number> = {}) {
    return translateForLocale(currentLocale.value, key, params)
}

export function setLocale(value: Locale) {
    if (!isLocale(value)) return
    currentLocale.value = value
    applyDocumentLanguage(value)
    try {
        window.localStorage.setItem(storageKey, value)
    } catch {
    }
}

export function formatDateTime(value: string | null | undefined, includeSeconds = false, fallback?: string) {
    if (!value) return fallback || t('common.notAvailable')
    const date = new Date(value)
    if (Number.isNaN(date.getTime())) return String(value)
    return new Intl.DateTimeFormat(localeTag.value, {
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        second: includeSeconds ? '2-digit' : undefined,
        hour12: false
    }).format(date)
}

export function apiErrorMessage(code: unknown, status: number) {
    const normalized = String(code || '').trim()
    const localized = (activeLocaleConfig.value.apiErrors as Record<string, string>)[normalized]
    if (localized) return localized
    if (normalized) return t('error.requestFailedCode', { code: normalized })
    return t('error.requestFailed', { status })
}

export function useI18n() {
    return {
        locale,
        localeTag,
        localeOptions,
        activeLocaleConfig,
        setLocale,
        t
    }
}

window.addEventListener('storage', (event) => {
    if (event.key === storageKey && isLocale(event.newValue)) {
        currentLocale.value = event.newValue
        applyDocumentLanguage(event.newValue)
    }
})
