const COOKIE_MAX_AGE_SECONDS = 60 * 60 * 24 * 365 * 10
const PASSKEY_PREFERENCE_COOKIE = 'NACT_PASSKEY_PREFERRED'
const PASSKEY_ONBOARDING_PREFIX = 'NACT_PASSKEY_ONBOARDING_'

function readCookie(name: string) {
    const encodedName = encodeURIComponent(name)
    const entry = document.cookie
        .split(';')
        .map((value) => value.trim())
        .find((value) => value.startsWith(`${encodedName}=`))
    try {
        return entry ? decodeURIComponent(entry.slice(encodedName.length + 1)) : null
    } catch {
        return null
    }
}

function writeDurableCookie(name: string) {
    const secure = window.location.protocol === 'https:' ? '; Secure' : ''
    document.cookie = `${encodeURIComponent(name)}=1; Max-Age=${COOKIE_MAX_AGE_SECONDS}; Path=/; SameSite=Lax${secure}`
}

function onboardingCookieName(userId: number | string) {
    return `${PASSKEY_ONBOARDING_PREFIX}${String(userId)}`
}

export function hasPasskeyPreference() {
    return readCookie(PASSKEY_PREFERENCE_COOKIE) === '1'
}

export function markPasskeyPreferred() {
    writeDurableCookie(PASSKEY_PREFERENCE_COOKIE)
}

export function hasSeenPasskeyOnboarding(userId: number | string) {
    return readCookie(onboardingCookieName(userId)) === '1'
}

export function markPasskeyOnboardingShown(userId: number | string) {
    writeDurableCookie(onboardingCookieName(userId))
}

export const browserPreferenceCookieNames = {
    passkey: PASSKEY_PREFERENCE_COOKIE,
    onboardingPrefix: PASSKEY_ONBOARDING_PREFIX
} as const
