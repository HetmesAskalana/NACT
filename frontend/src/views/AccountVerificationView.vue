<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import type { FormInst, FormRules } from 'naive-ui'
import { useRouter } from 'vue-router'
import AccountValidationInput from '../components/AccountValidationInput.vue'
import PublicAuthLayout from '../components/PublicAuthLayout.vue'
import VerificationStatusMark from '../components/VerificationStatusMark.vue'
import PasswordRequirementsInput from '../components/PasswordRequirementsInput.vue'
import { api, ApiError } from '../api/http'
import { formatDateTime, useI18n } from '../i18n'
import { useSession } from '../stores/session'
import { accountRules, matchingRule, requiredRule, validateForm } from '../validation'

type VerificationPurpose = 'REGISTER' | 'PASSWORD_RESET' | 'EMAIL_UPDATE'
type VerificationState = 'loading' | 'ready' | 'submitting' | 'success' | 'error'

interface VerificationDetails {
    purpose: VerificationPurpose
    email_hint: string
    expires_at: string
}

const router = useRouter()
const session = useSession()
const { t } = useI18n()
const state = ref<VerificationState>('loading')
const token = ref(readAndClearToken())
let disposed = false
let validating = false
const inspectionController = new AbortController()
const details = ref<VerificationDetails | null>(null)
const errorMessage = ref('')
const username = ref('')
const password = ref('')
const confirmPassword = ref('')
const formRef = ref<FormInst | null>(null)
const validationAttempted = ref(false)
const formModel = computed(() => ({
    username: username.value,
    password: password.value,
    confirmPassword: confirmPassword.value
}))
const formRules = computed<FormRules>(() => ({
    username: purpose.value === 'REGISTER' ? accountRules(t).username : [],
    password: accountRules(t).password,
    confirmPassword: [
        requiredRule(t('validation.confirmationRequired')),
        matchingRule(() => password.value, t('validation.passwordMismatch'))
    ]
}))

const submitting = computed(() => state.value === 'submitting')
const purpose = computed(() => details.value?.purpose)
const title = computed(() => {
    if (purpose.value === 'REGISTER') return t('verification.registerTitle')
    if (purpose.value === 'PASSWORD_RESET') return t('verification.resetTitle')
    return t('verification.emailUpdateTitle')
})
const intro = computed(() => {
    if (purpose.value === 'REGISTER') return t('verification.registerIntro')
    if (purpose.value === 'PASSWORD_RESET') return t('verification.resetIntro')
    return t('verification.emailUpdateIntro')
})
const securityDescription = computed(() => {
    if (purpose.value === 'REGISTER') return t('verification.securityDescriptionRegister')
    if (purpose.value === 'PASSWORD_RESET') return t('verification.securityDescriptionReset')
    if (purpose.value === 'EMAIL_UPDATE') return t('verification.securityDescriptionEmailUpdate')
    return t('verification.securityDescription')
})
const successMessage = computed(() => {
    if (purpose.value === 'REGISTER') return t('verification.registrationComplete')
    if (purpose.value === 'PASSWORD_RESET') return t('verification.passwordResetComplete')
    return t('verification.emailUpdateComplete')
})

function readAndClearToken() {
    const fragment = new URLSearchParams(window.location.hash.slice(1))
    const value = fragment.get('token')?.trim() || ''
    window.history.replaceState(window.history.state, document.title, `${window.location.pathname}${window.location.search}`)
    return value
}

async function inspectLink() {
    state.value = 'loading'
    if (!token.value) {
        errorMessage.value = t('verification.missingLink')
        state.value = 'error'
        return
    }
    try {
        const result = await api<VerificationDetails>('/auth/verification/inspect', {
            method: 'POST',
            signal: inspectionController.signal,
            body: JSON.stringify({ token: token.value })
        })
        if (disposed) return
        if (!result || !['REGISTER', 'PASSWORD_RESET', 'EMAIL_UPDATE'].includes(result.purpose)
                || typeof result.email_hint !== 'string'
                || !result.expires_at || Number.isNaN(new Date(result.expires_at).getTime())) {
            throw new Error(t('error.invalidResponse'))
        }
        details.value = result
        state.value = 'ready'
    } catch (error: any) {
        if (disposed) return
        const invalid = error instanceof ApiError && error.code === 'INVALID_VERIFICATION_LINK'
        if (invalid) token.value = ''
        errorMessage.value = invalid ? t('verification.missingLink') : error.message
        state.value = 'error'
    }
}

async function completeVerification() {
    if (validating || state.value !== 'ready' || !details.value || !token.value) return
    if (details.value.purpose !== 'EMAIL_UPDATE') {
        validating = true
        validationAttempted.value = true
        const valid = await validateForm(formRef)
        validating = false
        if (!valid || disposed) return
    }
    state.value = 'submitting'
    errorMessage.value = ''
    try {
        if (details.value.purpose === 'REGISTER') {
            await api('/auth/register', {
                method: 'POST',
                body: JSON.stringify({ token: token.value, username: username.value, password: password.value })
            })
        } else if (details.value.purpose === 'PASSWORD_RESET') {
            await api('/auth/password-reset', {
                method: 'POST',
                body: JSON.stringify({ token: token.value, password: password.value })
            })
            session.clear()
        } else {
            await api('/auth/email-update', {
                method: 'POST',
                body: JSON.stringify({ token: token.value })
            })
            session.clear()
        }
        token.value = ''
        password.value = ''
        confirmPassword.value = ''
        state.value = 'success'
    } catch (error: any) {
        if (disposed) return
        errorMessage.value = error.message
        if (error instanceof ApiError && error.code === 'INVALID_VERIFICATION_LINK') {
            token.value = ''
            password.value = ''
            confirmPassword.value = ''
            state.value = 'error'
        } else {
            state.value = 'ready'
        }
    }
}

function backToLogin() {
    router.push('/login')
}

onMounted(inspectLink)
onBeforeUnmount(() => {
    disposed = true
    inspectionController.abort()
    token.value = ''
    password.value = ''
    confirmPassword.value = ''
})
</script>

<template>
    <PublicAuthLayout verification :title="t('verification.securityTitle')" :description="securityDescription">
            <div v-if="state === 'loading'" class="verification-state">
                <span class="verification-progress" aria-hidden="true"></span>
                <h1>{{ t('verification.loading') }}</h1>
                <p>{{ t('verification.loadingHelp') }}</p>
            </div>

            <div v-else-if="state === 'error'" class="verification-state">
                <VerificationStatusMark status="error" />
                <h1>{{ t(token ? 'verification.checkFailed' : 'verification.invalidTitle') }}</h1>
                <n-alert type="error" :show-icon="false">{{ errorMessage }}</n-alert>
                <p v-if="!token">{{ t('verification.invalidHelp') }}</p>
                <n-button v-if="token" type="primary" block @click="inspectLink">{{ t('common.retry') }}</n-button>
                <n-button :type="token ? 'default' : 'primary'" :secondary="Boolean(token)" block @click="backToLogin">{{ t('login.backToLogin') }}</n-button>
            </div>

            <div v-else-if="state === 'success'" class="verification-state">
                <VerificationStatusMark status="success" />
                <h1>{{ t('verification.completeTitle') }}</h1>
                <p>{{ successMessage }}</p>
                <n-button type="primary" block @click="backToLogin">{{ t('verification.signIn') }}</n-button>
            </div>

            <div v-else-if="details" class="verification-form">
                <div class="verification-heading">
                    <n-tag size="small" type="info">{{ t('verification.secureLink') }}</n-tag>
                    <h1>{{ title }}</h1>
                    <p>{{ intro }}</p>
                </div>

                <dl class="verification-meta">
                    <div>
                        <dt>{{ t('verification.email') }}</dt>
                        <dd>{{ details.email_hint }}</dd>
                    </div>
                    <div>
                        <dt>{{ t('verification.expiresAt') }}</dt>
                        <dd>{{ formatDateTime(details.expires_at) }}</dd>
                    </div>
                </dl>

                <n-alert v-if="errorMessage" type="error" :show-icon="false" class="verification-alert">{{ errorMessage }}</n-alert>

                <n-form v-if="details.purpose === 'REGISTER'" ref="formRef" class="verification-account-form" :model="formModel" :rules="formRules" :disabled="submitting" @submit.prevent="completeVerification">
                    <n-form-item path="username" :label="t('login.username')" :show-feedback="false">
                        <AccountValidationInput
                            v-model:value="username"
                            :validation-rules="formRules.username"
                            :validation-attempted="validationAttempted"
                            :input-props="{ autocomplete: 'username' }"
                            :placeholder="t('placeholder.username')"
                            autofocus
                        />
                    </n-form-item>
                    <n-form-item path="password" :label="t('login.password')" :show-feedback="false">
                        <PasswordRequirementsInput
                            v-model:value="password"
                            :validation-rules="formRules.password"
                            :validation-attempted="validationAttempted"
                            type="password"
                            show-password-on="click"
                            :input-props="{ autocomplete: 'new-password' }"
                            :placeholder="t('login.password')"
                        />
                    </n-form-item>
                    <n-form-item path="confirmPassword" :label="t('login.confirmPassword')" :show-feedback="false">
                        <AccountValidationInput
                            v-model:value="confirmPassword"
                            :validation-rules="formRules.confirmPassword"
                            :validation-attempted="validationAttempted"
                            type="password"
                            show-password-on="click"
                            :input-props="{ autocomplete: 'new-password' }"
                            :placeholder="t('login.confirmPassword')"
                        />
                    </n-form-item>
                    <n-button attr-type="submit" type="primary" block :loading="submitting">{{ t('verification.createAccount') }}</n-button>
                </n-form>

                <n-form v-else-if="details.purpose === 'PASSWORD_RESET'" ref="formRef" class="verification-account-form" :model="formModel" :rules="formRules" :disabled="submitting" @submit.prevent="completeVerification">
                    <n-form-item path="password" :label="t('login.newPassword')" :show-feedback="false">
                        <PasswordRequirementsInput
                            v-model:value="password"
                            :validation-rules="formRules.password"
                            :validation-attempted="validationAttempted"
                            type="password"
                            show-password-on="click"
                            :input-props="{ autocomplete: 'new-password' }"
                            :placeholder="t('login.newPassword')"
                            autofocus
                        />
                    </n-form-item>
                    <n-form-item path="confirmPassword" :label="t('login.confirmNewPassword')" :show-feedback="false">
                        <AccountValidationInput
                            v-model:value="confirmPassword"
                            :validation-rules="formRules.confirmPassword"
                            :validation-attempted="validationAttempted"
                            type="password"
                            show-password-on="click"
                            :input-props="{ autocomplete: 'new-password' }"
                            :placeholder="t('login.confirmNewPassword')"
                        />
                    </n-form-item>
                    <n-button attr-type="submit" type="primary" block :loading="submitting">{{ t('verification.setNewPassword') }}</n-button>
                </n-form>

                <div v-else class="verification-confirm">
                    <n-alert type="warning" :show-icon="false">{{ t('verification.emailUpdateWarning') }}</n-alert>
                    <n-button type="primary" block :loading="submitting" @click="completeVerification">{{ t('verification.confirmEmailUpdate') }}</n-button>
                </div>
            </div>
    </PublicAuthLayout>
</template>
