<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { onBeforeRouteLeave, useRoute, useRouter } from 'vue-router'
import { KeyOutline, LockClosedOutline } from '@vicons/ionicons5'
import { useMessage, type FormInst, type FormRules } from 'naive-ui'
import AccountValidationInput from '../components/AccountValidationInput.vue'
import PublicAuthLayout from '../components/PublicAuthLayout.vue'
import {
    hasPasskeyPreference,
    hasSeenPasskeyOnboarding,
    markPasskeyOnboardingShown
} from '../browserPreferences'
import { useSession } from '../stores/session'
import { api } from '../api/http'
import { useI18n } from '../i18n'
import { accountRules, validateForm } from '../validation'
import {
    conditionalPasskeysAvailable,
    isPasskeyCancellation,
    isPasskeyFeatureDisabled,
    loadPasskeyCapabilities,
    passkeysSupported
} from '../webauthn'

const principal = ref('')
const password = ref('')
const mode = ref<'login' | 'register' | 'reset'>('login')
const registerEmail = ref('')
const resetPrincipal = ref('')
const loading = ref(false)
const registerFormRef = ref<FormInst | null>(null)
const resetFormRef = ref<FormInst | null>(null)
const registerValidationAttempted = ref(false)
const resetValidationAttempted = ref(false)
const passkeyLoading = ref(false)
const passkeyServerEnabled = ref<boolean | null>(null)
const passkeyBrowserSupported = ref(passkeysSupported())
const preferredPasskeyAtEntry = hasPasskeyPreference()
const loginMethod = ref<'password' | 'passkey'>(preferredPasskeyAtEntry ? 'passkey' : 'password')
const passkeyLoginMode = computed(() => mode.value === 'login'
    && loginMethod.value === 'passkey'
    && passkeyServerEnabled.value === true
    && passkeyBrowserSupported.value)
const preferredPasskeyMode = computed(() => preferredPasskeyAtEntry && passkeyLoginMode.value)
const loginMethodSwitchAvailable = computed(() => mode.value === 'login'
    && passkeyServerEnabled.value === true
    && passkeyBrowserSupported.value)
const loginModel = computed(() => ({ principal: principal.value, password: password.value }))
const registerModel = computed(() => ({ email: registerEmail.value }))
const resetModel = computed(() => ({ principal: resetPrincipal.value }))
const router = useRouter()
const route = useRoute()
const session = useSession()
const message = useMessage()
const { locale, t } = useI18n()
const registerRules = computed<FormRules>(() => ({ email: accountRules(t).email }))
const resetRules = computed<FormRules>(() => ({ principal: accountRules(t).principal }))
let passkeyController: AbortController | null = null
let passkeyAttempt = 0
let preferredAutoAttempted = false
let active = true

function abortPasskeyCeremony() {
    passkeyAttempt += 1
    passkeyController?.abort()
    passkeyController = null
}

function disablePasskeys() {
    passkeyServerEnabled.value = false
    abortPasskeyCeremony()
}

async function initializePasskeys() {
    try {
        const capabilities = await loadPasskeyCapabilities()
        if (!active) return
        passkeyServerEnabled.value = capabilities.enabled
        if (!capabilities.enabled) {
            abortPasskeyCeremony()
            return
        }
        if (mode.value !== 'login' || loading.value) return
        if (preferredPasskeyAtEntry && loginMethod.value === 'passkey' && passkeyBrowserSupported.value) {
            if (!preferredAutoAttempted) {
                preferredAutoAttempted = true
                await loginWithPasskey()
            }
            return
        }
        await startConditionalPasskeyLogin()
    } catch {
        if (active) passkeyServerEnabled.value = null
    }
}

async function startConditionalPasskeyLogin() {
    if (passkeyServerEnabled.value !== true
            || !passkeyBrowserSupported.value
            || mode.value !== 'login'
            || preferredPasskeyAtEntry
            || loginMethod.value !== 'password') return
    const attempt = ++passkeyAttempt
    let available = false
    try {
        available = await conditionalPasskeysAvailable()
    } catch {
        return
    }
    if (!available || attempt !== passkeyAttempt || mode.value !== 'login') return
    const controller = new AbortController()
    passkeyController = controller
    try {
        await session.loginWithConditionalPasskey(controller.signal)
        if (!controller.signal.aborted) await router.push(postLoginTarget())
    } catch (error: any) {
        if (isPasskeyFeatureDisabled(error)) disablePasskeys()
    } finally {
        if (passkeyController === controller) passkeyController = null
    }
}

onMounted(() => {
    const query = { ...route.query }
    let queryChanged = false
    if (route.query.expired) {
        message.info(t('error.sessionExpired'))
        delete query.expired
        queryChanged = true
    }
    if (queryChanged) void router.replace({ path: route.path, query })
    void initializePasskeys()
})

async function submit() {
    if (loading.value || passkeyLoading.value) return
    abortPasskeyCeremony()
    loading.value = true
    try {
        await session.login(principal.value, password.value, locale.value)
        const destination = postLoginTarget()
        if (destination !== '/tasks') {
            await router.push(destination)
        } else if (await shouldShowPasskeyOnboarding()) {
            const userId = session.user.id
            markPasskeyOnboardingShown(userId)
            await router.push('/passkey-onboarding')
        } else {
            await router.push('/tasks')
        }
    } catch (e: any) {
        message.error(e.message)
    } finally {
        loading.value = false
    }
}

function postLoginTarget() {
    const value = Array.isArray(route.query.next) ? route.query.next[0] : route.query.next
    if (typeof value !== 'string'
            || value.length > 2048
            || !value.startsWith('/')
            || value.startsWith('//')) return session.homePath
    const resolved = router.resolve(value)
    if (!resolved.matched.length
            || resolved.path === '/login'
            || resolved.path.startsWith('/account/')) return session.homePath
    const requiredAny = resolved.meta.requiredAny as string[] | undefined
    if (requiredAny?.length && !session.hasAnyPermission(requiredAny)) return session.homePath
    return value
}

async function shouldShowPasskeyOnboarding() {
    const userId = session.user?.id
    if (!userId
            || !passkeyBrowserSupported.value
            || !Boolean(session.user?.emailVerified || session.user?.email_verified)
            || hasSeenPasskeyOnboarding(userId)) return false
    if (passkeyServerEnabled.value === null) {
        try {
            passkeyServerEnabled.value = (await loadPasskeyCapabilities()).enabled
        } catch {
            return false
        }
    }
    return passkeyServerEnabled.value === true
}

async function sendRegistrationLink() {
    if (loading.value) return
    registerValidationAttempted.value = true
    if (!await validateForm(registerFormRef)) return
    loading.value = true
    try {
        await api('/auth/register-link', {
            method: 'POST',
            body: JSON.stringify({ email: registerEmail.value, locale: locale.value })
        })
        message.success(t('login.registrationLinkSent'))
    } catch (error: any) {
        message.error(error.message)
    } finally {
        loading.value = false
    }
}

function openPasswordReset() {
    resetPrincipal.value = principal.value
    resetValidationAttempted.value = false
    mode.value = 'reset'
}

async function loginWithPasskey() {
    if (passkeyLoading.value || loading.value) return
    if (passkeyServerEnabled.value !== true) return
    if (!passkeyBrowserSupported.value) {
        message.warning(t('login.passkeyUnavailable'))
        return
    }
    abortPasskeyCeremony()
    const controller = new AbortController()
    passkeyController = controller
    passkeyLoading.value = true
    try {
        await session.loginWithPasskey(controller.signal)
        await router.push(postLoginTarget())
    } catch (error: any) {
        if (isPasskeyFeatureDisabled(error)) {
            disablePasskeys()
        } else if (isPasskeyCancellation(error)) {
            if (!preferredPasskeyMode.value) message.info(t('login.passkeyCancelled'))
        } else {
            message.error(error?.message || String(error))
        }
    } finally {
        if (passkeyController === controller) passkeyController = null
        passkeyLoading.value = false
    }
}

async function sendPasswordResetLink() {
    if (loading.value) return
    resetValidationAttempted.value = true
    if (!await validateForm(resetFormRef)) return
    loading.value = true
    try {
        await api('/auth/password-reset-link', {
            method: 'POST',
            body: JSON.stringify({ principal: resetPrincipal.value, locale: locale.value })
        })
        message.success(t('login.resetLinkSent'))
    } catch (error: any) {
        message.error(error.message)
    } finally {
        loading.value = false
    }
}

function returnToPasswordLogin() {
    abortPasskeyCeremony()
    loginMethod.value = 'password'
}

function showPasskeyLogin() {
    abortPasskeyCeremony()
    loginMethod.value = 'passkey'
}

function toggleLoginMethod() {
    if (passkeyLoginMode.value) returnToPasswordLogin()
    else showPasskeyLogin()
}

watch(mode, (next) => {
    abortPasskeyCeremony()
    if (next === 'login' && loginMethod.value === 'password') void startConditionalPasskeyLogin()
})
onBeforeRouteLeave(() => abortPasskeyCeremony())
onBeforeUnmount(() => {
    active = false
    abortPasskeyCeremony()
})
</script>

<template>
    <PublicAuthLayout title="Task Manager for Coding Agents" :description="t('login.tagline')" :card-class="{ 'has-login-method-corner': loginMethodSwitchAvailable }">
            <button
                v-if="loginMethodSwitchAvailable"
                class="login-method-corner"
                type="button"
                :disabled="loading"
                :aria-label="passkeyLoginMode ? t('login.switchToPassword') : t('login.switchToPasskey')"
                :title="passkeyLoginMode ? t('login.switchToPassword') : t('login.switchToPasskey')"
                @click="toggleLoginMethod"
            >
                <n-icon aria-hidden="true">
                    <LockClosedOutline v-if="passkeyLoginMode" />
                    <KeyOutline v-else />
                </n-icon>
            </button>
            <n-tabs v-model:value="mode" animated>
                <n-tab-pane name="login" :tab="t('login.login')">
                    <n-form :model="loginModel" @submit.prevent="submit">
                        <div v-if="passkeyLoginMode" class="preferred-passkey-login">
                            <h3>{{ t('login.passkeyModeTitle') }}</h3>
                            <n-button attr-type="button" type="primary" block :loading="passkeyLoading" @click="loginWithPasskey">
                                {{ t('login.passkeyLogin') }}
                            </n-button>
                        </div>
                        <template v-else>
                            <n-form-item
                                :label="t('login.principal')"
                                :label-props="{ id: 'login-principal-label', for: 'login-principal' }"
                            >
                                <n-input
                                    v-model:value="principal"
                                    autofocus
                                    :input-props="{ id: 'login-principal', 'aria-labelledby': 'login-principal-label', autocomplete: 'username webauthn' }"
                                    :placeholder="t('placeholder.principal')"
                                />
                            </n-form-item>
                            <n-form-item
                                :label="t('login.password')"
                                :label-props="{ id: 'login-password-label', for: 'login-password' }"
                            >
                                <n-input
                                    v-model:value="password"
                                    type="password"
                                    show-password-on="click"
                                    :input-props="{ id: 'login-password', 'aria-labelledby': 'login-password-label', autocomplete: 'current-password' }"
                                    :placeholder="t('login.password')"
                                />
                            </n-form-item>
                            <n-button attr-type="submit" type="primary" block :loading="loading">{{ t('login.login') }}</n-button>
                            <div class="forgot-row">
                                <button class="forgot-link" type="button" @click="openPasswordReset">{{ t('login.forgotPassword') }}</button>
                            </div>
                        </template>
                    </n-form>
                </n-tab-pane>
                <n-tab-pane name="register" :tab="t('login.register')">
                    <n-form ref="registerFormRef" :model="registerModel" :rules="registerRules" @submit.prevent="sendRegistrationLink">
                        <n-form-item path="email" :label="t('login.email')" :show-feedback="false">
                            <AccountValidationInput
                                v-model:value="registerEmail"
                                :validation-rules="registerRules.email"
                                :validation-attempted="registerValidationAttempted"
                                :input-props="{ autocomplete: 'email' }"
                                :placeholder="t('placeholder.email')"
                            />
                        </n-form-item>
                        <p class="form-help registration-help">{{ t('login.registrationLinkHelp') }}</p>
                        <n-button attr-type="submit" type="primary" block :loading="loading">{{ t('login.sendRegistrationLink') }}</n-button>
                    </n-form>
                </n-tab-pane>
                <n-tab-pane v-if="mode === 'reset'" name="reset" :tab="t('login.resetPassword')">
                    <n-form ref="resetFormRef" :model="resetModel" :rules="resetRules" @submit.prevent="sendPasswordResetLink">
                        <n-form-item path="principal" :label="t('login.principal')" :show-feedback="false">
                            <AccountValidationInput
                                v-model:value="resetPrincipal"
                                :validation-rules="resetRules.principal"
                                :validation-attempted="resetValidationAttempted"
                                :input-props="{ autocomplete: 'username' }"
                                :placeholder="t('placeholder.principal')"
                            />
                        </n-form-item>
                        <p class="form-help">{{ t('login.resetLinkHelp') }}</p>
                        <div class="toolbar compact">
                            <n-button attr-type="submit" type="primary" :loading="loading">{{ t('login.sendResetLink') }}</n-button>
                            <n-button secondary @click="mode = 'login'">{{ t('login.backToLogin') }}</n-button>
                        </div>
                    </n-form>
                </n-tab-pane>
            </n-tabs>
    </PublicAuthLayout>
</template>
