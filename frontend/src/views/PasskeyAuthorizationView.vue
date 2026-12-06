<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref } from 'vue'
import { onBeforeRouteLeave, useRouter } from 'vue-router'
import {
    KeyOutline,
    ReturnUpBackOutline
} from '@vicons/ionicons5'
import PublicAuthLayout from '../components/PublicAuthLayout.vue'
import VerificationStatusMark from '../components/VerificationStatusMark.vue'
import { ApiError } from '../api/http'
import { formatDateTime, useI18n } from '../i18n'
import { useSession } from '../stores/session'
import {
    capturePasskeyAuthorizationFragment,
    inspectPasskeyAuthorization,
    isPasskeyCancellation,
    passkeysSupported,
    runAuthorizedPasskeyMutation,
    takePasskeyAuthorizationLink,
    type PasskeyAuthorizationDetails,
    type PasskeyAuthorizationVerification,
    type PasskeyCompletionTarget,
    type PasskeyPurpose,
    verifyPasskeyAuthorization
} from '../webauthn'

type AuthorizationState =
    | 'checking'
    | 'confirm'
    | 'authorizing'
    | 'starting'
    | 'initiator-approved'
    | 'success'
    | 'missing'
    | 'failure'

capturePasskeyAuthorizationFragment()
const authorizationLink = takePasskeyAuthorizationLink()
let emailToken = authorizationLink?.token || ''
const expectedPurpose = authorizationLink?.purpose || null

const router = useRouter()
const session = useSession()
const { t } = useI18n()
const state = ref<AuthorizationState>('checking')
const details = ref<PasskeyAuthorizationDetails | null>(null)
const errorMessage = ref('')
const verifiedContinuation = ref('')
const currentBrowserRiskOpen = ref(false)
const currentBrowserRiskAccepted = ref(false)
const freshLoginRequired = ref(false)
let ceremonyController: AbortController | null = null
let sessionLoadPromise: Promise<void> | null = null
let disposed = false

const purpose = computed<PasskeyPurpose | undefined>(() => details.value?.purpose)
const title = computed(() => {
    if (purpose.value === 'ADD') return t('passkey.addTitle')
    if (purpose.value === 'DELETE') return t('passkey.deleteTitle')
    return t('passkey.authorizationTitle')
})
const createsPasskey = computed(() => purpose.value === 'ADD')
const canCreateInCurrentBrowser = computed(() => purpose.value === 'ADD')
const sameInitiatingContext = computed(() => Boolean(
    details.value?.same_initiating_context && canCreateInCurrentBrowser.value
))
const canConfirm = computed(() => state.value === 'confirm')
const canRetryMutation = computed(() => Boolean(verifiedContinuation.value && details.value))
const canReturnToAccount = computed(() => !freshLoginRequired.value && session.authenticated)
const successDescription = computed(() => freshLoginRequired.value
    ? t('passkey.successDescription')
    : canReturnToAccount.value
        ? t('passkey.successSessionDescription')
        : t('passkey.successSignInDescription'))

function validDetails(value: PasskeyAuthorizationDetails) {
    const purposes: PasskeyPurpose[] = ['ADD', 'DELETE']
    if (!value || !purposes.includes(value.purpose)) return false
    if (value.same_initiating_context !== undefined
            && typeof value.same_initiating_context !== 'boolean') return false
    if (!value.expires_at || Number.isNaN(new Date(value.expires_at).getTime())) return false
    if (!value.requested_at || Number.isNaN(new Date(value.requested_at).getTime())) return false
    if (![value.request_device, value.request_browser, value.request_platform, value.request_ip]
            .every((item) => typeof item === 'string' && item.trim().length > 0)) return false
    if (!Array.isArray(value.target_credentials)
            || !value.target_credentials.every((target) =>
                typeof target.device_identifier === 'string'
                && target.device_identifier.trim().length > 0)) return false
    return value.purpose === 'DELETE'
        ? value.target_credentials.length > 0
        : value.target_credentials.length === 0
}

function sameBinding(
    initial: PasskeyAuthorizationDetails,
    verified: PasskeyAuthorizationVerification
) {
    return verified.purpose === initial.purpose
        && JSON.stringify(verified.target_credentials) === JSON.stringify(initial.target_credentials)
        && verified.request_device === initial.request_device
        && verified.request_browser === initial.request_browser
        && verified.request_platform === initial.request_platform
        && verified.request_ip === initial.request_ip
        && verified.requested_at === initial.requested_at
}

async function inspectLink() {
    state.value = 'checking'
    if (!emailToken || !expectedPurpose) {
        state.value = 'missing'
        return
    }
    try {
        const result = await inspectPasskeyAuthorization(emailToken, expectedPurpose)
        if (disposed) return
        if (!validDetails(result) || result.purpose !== expectedPurpose) {
            throw new Error(t('error.invalidResponse'))
        }
        details.value = result
        state.value = 'confirm'
    } catch (error: any) {
        if (disposed) return
        if (error instanceof ApiError && error.code === 'INVALID_PASSKEY_AUTHORIZATION') {
            emailToken = ''
            state.value = 'missing'
        } else {
            errorMessage.value = error.message
            state.value = 'failure'
        }
    }
}

async function runMutation() {
    if (disposed || !details.value || !verifiedContinuation.value) return
    state.value = 'starting'
    errorMessage.value = ''
    await nextTick()
    if (disposed) return
    const controller = new AbortController()
    ceremonyController = controller
    try {
        const result = await runAuthorizedPasskeyMutation({
            purpose: details.value.purpose,
            target_credential_row_ids: [],
            continuation_token: verifiedContinuation.value
        }, controller.signal)
        verifiedContinuation.value = ''
        freshLoginRequired.value = result.fresh_login_required
        if (freshLoginRequired.value) session.clear()
        state.value = 'success'
    } catch (error: any) {
        if (controller.signal.aborted) return
        errorMessage.value = isPasskeyCancellation(error)
            ? t('passkey.ceremonyCancelled')
            : error?.message || String(error)
        state.value = 'failure'
    } finally {
        if (ceremonyController === controller) ceremonyController = null
    }
}

async function confirmAuthorization(completionTarget: PasskeyCompletionTarget) {
    if (state.value !== 'confirm' || !details.value || !emailToken) return
    if (completionTarget !== 'INITIATING_BROWSER'
            && (!createsPasskey.value || !passkeysSupported())) {
        errorMessage.value = t('profile.passkeyUnsupported')
        state.value = 'failure'
        return
    }
    state.value = 'authorizing'
    errorMessage.value = ''
    await nextTick()
    if (disposed) return
    try {
        const verified = await verifyPasskeyAuthorization(
            emailToken,
            details.value.purpose,
            completionTarget
        )
        if (disposed) return
        emailToken = ''
        if (!validDetails(verified) || !sameBinding(details.value, verified)) {
            throw new Error(t('error.invalidResponse'))
        }
        if (verified.continue_here !== (completionTarget !== 'INITIATING_BROWSER')) {
            throw new Error(t('error.invalidResponse'))
        }
        if (!verified.continue_here) {
            if (verified.continuation_token) throw new Error(t('error.invalidResponse'))
            state.value = 'initiator-approved'
            return
        }
        if (verified.purpose !== 'DELETE' && !passkeysSupported()) {
            errorMessage.value = t('profile.passkeyUnsupported')
            state.value = 'failure'
            return
        }
        if (!verified.continuation_token) throw new Error(t('error.invalidResponse'))
        verifiedContinuation.value = verified.continuation_token
        if (verified.purpose === 'ADD' && sessionLoadPromise) {
            await sessionLoadPromise
        }
        await runMutation()
    } catch (error: any) {
        if (disposed) return
        errorMessage.value = error?.message || String(error)
        state.value = 'failure'
    }
}

function approveInitiatingBrowser() {
    if (sameInitiatingContext.value && passkeysSupported()) {
        void confirmAuthorization('LINK_PAGE_FOR_INITIATING_BROWSER')
        return
    }
    void confirmAuthorization('INITIATING_BROWSER')
}

function openCurrentBrowserRisk() {
    currentBrowserRiskAccepted.value = false
    currentBrowserRiskOpen.value = true
}

function createInCurrentBrowser() {
    if (!currentBrowserRiskAccepted.value || !passkeysSupported()) return
    currentBrowserRiskOpen.value = false
    void confirmAuthorization('LINK_BROWSER')
}

function retry() {
    if (emailToken && !details.value) {
        void inspectLink()
        return
    }
    if (canRetryMutation.value) {
        void runMutation()
        return
    }
    if (emailToken && details.value) {
        state.value = 'confirm'
        errorMessage.value = ''
        return
    }
    void router.replace('/login')
}

function backAfterSuccess() {
    if (freshLoginRequired.value) session.clear()
    void router.replace(canReturnToAccount.value
        ? { path: '/profile', query: { section: 'account' } }
        : '/login')
}

function backToLogin() {
    session.clear()
    void router.replace('/login')
}

function abortCeremony() {
    ceremonyController?.abort()
    ceremonyController = null
}

onMounted(() => {
    void inspectLink()
    if (!session.loaded && expectedPurpose && ['ADD', 'DELETE'].includes(expectedPurpose)) {
        sessionLoadPromise = session.load().catch(() => undefined)
    }
})
function dispose() {
    disposed = true
    emailToken = ''
    verifiedContinuation.value = ''
    abortCeremony()
}
onBeforeRouteLeave(dispose)
onBeforeUnmount(dispose)
</script>

<template>
    <PublicAuthLayout verification card-class="passkey-email-card" :title="t('passkey.authorizationTitle')" :description="t('passkey.authorizationDescription')">
            <div v-if="state === 'checking'" class="verification-state">
                <span class="verification-progress" aria-hidden="true"></span>
                <h1>{{ t('passkey.checking') }}</h1>
            </div>

            <div v-else-if="state === 'confirm' && details" class="verification-form passkey-authorization-form">
                <div class="verification-heading">
                    <n-tag size="small" type="info">{{ t('verification.secureLink') }}</n-tag>
                    <h1>{{ title }}</h1>
                    <p>{{ t(sameInitiatingContext
                        ? 'passkey.sameInitiatingContextDescription'
                        : 'passkey.confirmDescription') }}</p>
                </div>
                <dl class="verification-meta passkey-authorization-meta">
                    <div>
                        <dt>{{ t('passkey.purpose') }}</dt>
                        <dd>{{ title }}</dd>
                    </div>
                    <div v-if="details.target_credentials.length" class="passkey-targets">
                        <dt>{{ t('passkey.targetDevices') }}</dt>
                        <dd><ul class="passkey-target-list" tabindex="0" :aria-label="t('passkey.targetDevices')">
                            <li v-for="(target, index) in details.target_credentials" :key="index">{{ target.device_identifier }}</li>
                        </ul></dd>
                    </div>
                    <div>
                        <dt>{{ t('passkey.requestDevice') }}</dt>
                        <dd>{{ details.request_device }}</dd>
                    </div>
                    <div>
                        <dt>{{ t('passkey.requestBrowser') }}</dt>
                        <dd>{{ details.request_browser }}</dd>
                    </div>
                    <div>
                        <dt>{{ t('passkey.requestPlatform') }}</dt>
                        <dd>{{ details.request_platform }}</dd>
                    </div>
                    <div>
                        <dt>{{ t('passkey.requestIp') }}</dt>
                        <dd>{{ details.request_ip }}</dd>
                    </div>
                    <div>
                        <dt>{{ t('passkey.requestedAt') }}</dt>
                        <dd>{{ formatDateTime(details.requested_at) }}</dd>
                    </div>
                    <div>
                        <dt>{{ t('verification.expiresAt') }}</dt>
                        <dd>{{ formatDateTime(details.expires_at) }}</dd>
                    </div>
                </dl>
                <n-alert v-if="purpose === 'DELETE'" type="warning" :show-icon="false">
                    {{ t('passkey.deleteConfirm') }}
                </n-alert>
                <div class="passkey-authorization-actions">
                    <n-button type="primary" block :disabled="!canConfirm" @click="approveInitiatingBrowser">
                        {{ sameInitiatingContext && passkeysSupported()
                            ? t('passkey.confirmAndContinueHere')
                            : t('passkey.approveInitiatingBrowser') }}
                    </n-button>
                    <button
                        v-if="canCreateInCurrentBrowser && !sameInitiatingContext"
                        class="passkey-current-browser-link"
                        type="button"
                        @click="openCurrentBrowserRisk"
                    >
                        {{ t('passkey.createInCurrentBrowserOption') }}
                    </button>
                </div>
            </div>

            <div v-else-if="state === 'authorizing'" class="verification-state passkey-email-authorizing">
                <span class="verification-progress" aria-hidden="true"></span>
                <h1>{{ t('passkey.authorizingTitle') }}</h1>
                <p>{{ t('passkey.authorizingDescription') }}</p>
            </div>

            <div v-else-if="state === 'starting'" class="verification-state passkey-email-starting">
                <span class="verification-progress" aria-hidden="true"></span>
                <VerificationStatusMark status="success"><n-icon><KeyOutline /></n-icon></VerificationStatusMark>
                <h1>{{ t('passkey.verifiedStartingTitle') }}</h1>
                <p>{{ t('passkey.verifiedStartingDescription') }}</p>
            </div>

            <div v-else-if="state === 'initiator-approved'" class="verification-state passkey-initiator-approved">
                <VerificationStatusMark status="success" />
                <h1>{{ t('passkey.initiatorApprovedTitle') }}</h1>
                <p>{{ t('passkey.initiatorApprovedDescription') }}</p>
            </div>

            <div v-else-if="state === 'success'" class="verification-state passkey-operation-success">
                <VerificationStatusMark status="success" />
                <h1>{{ t('passkey.successTitle') }}</h1>
                <p>{{ successDescription }}</p>
                <n-button type="primary" block @click="backAfterSuccess">
                    <template #icon><n-icon><ReturnUpBackOutline /></n-icon></template>
                    {{ canReturnToAccount ? t('passkey.returnToAccount') : t('passkey.returnToLogin') }}
                </n-button>
            </div>

            <div v-else-if="state === 'missing'" class="verification-state passkey-request-missing">
                <VerificationStatusMark status="error" />
                <h1>{{ t('passkey.missingTitle') }}</h1>
                <p>{{ t('passkey.missingDescription') }}</p>
                <n-button type="primary" block @click="backToLogin">{{ t('login.backToLogin') }}</n-button>
            </div>

            <div v-else class="verification-state passkey-operation-failure">
                <VerificationStatusMark status="error" />
                <h1>{{ t('passkey.failureTitle') }}</h1>
                <n-alert type="error" :show-icon="false">{{ errorMessage }}</n-alert>
                <p v-if="!canRetryMutation && !emailToken">{{ t('passkey.requestNewLink') }}</p>
                <n-button type="primary" block @click="retry">
                    {{ canRetryMutation || emailToken ? t('common.retry') : t('login.backToLogin') }}
                </n-button>
            </div>
        <n-modal v-model:show="currentBrowserRiskOpen">
            <div
                class="dialog-card dialog-compact passkey-current-browser-dialog"
                role="dialog"
                aria-modal="true"
                :aria-label="t('passkey.currentBrowserRiskTitle')"
            >
                <div class="dialog-head">
                    <div>
                        <span class="section-kicker">{{ t('passkey.kicker') }}</span>
                        <h2>{{ t('passkey.currentBrowserRiskTitle') }}</h2>
                    </div>
                </div>
                <p class="passkey-current-browser-benefit">
                    {{ t('passkey.currentBrowserBenefit') }}
                </p>
                <n-alert type="warning" :show-icon="false">
                    {{ t('passkey.currentBrowserRisk') }}
                </n-alert>
                <n-checkbox v-model:checked="currentBrowserRiskAccepted">
                    {{ t('passkey.currentBrowserAcknowledge') }}
                </n-checkbox>
                <div class="dialog-actions">
                    <n-button @click="currentBrowserRiskOpen = false">{{ t('common.cancel') }}</n-button>
                    <n-button
                        type="primary"
                        :disabled="!currentBrowserRiskAccepted || !passkeysSupported()"
                        @click="createInCurrentBrowser"
                    >
                        {{ t('passkey.currentBrowserConfirm') }}
                    </n-button>
                </div>
                <p v-if="!passkeysSupported()" class="passkey-current-browser-unsupported">
                    {{ t('profile.passkeyUnsupported') }}
                </p>
            </div>
        </n-modal>
    </PublicAuthLayout>
</template>
