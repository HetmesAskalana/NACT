<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import {
    MailOutline,
    RefreshOutline,
    TimeOutline
} from '@vicons/ionicons5'
import { ApiError } from '../api/http'
import PublicAuthLayout from '../components/PublicAuthLayout.vue'
import VerificationStatusMark from '../components/VerificationStatusMark.vue'
import { markPasskeyOnboardingShown } from '../browserPreferences'
import { formatDateTime, useI18n } from '../i18n'
import { useSession } from '../stores/session'
import {
    clearPendingPasskeyAuthorization,
    continuePasskeyAuthorization,
    isPasskeyCancellation,
    loadPasskeyAuthorizationStatus,
    loadPendingPasskeyAuthorization,
    replacePendingPasskeyContinuationToken,
    runAuthorizedPasskeyMutation,
    type PasskeyAuthorizationDetails,
    type PasskeyAuthorizationStatus
} from '../webauthn'

type SetupState =
    | 'loading'
    | 'waiting'
    | 'transferred'
    | 'starting'
    | 'cancelled'
    | 'success'
    | 'expired'
    | 'missing'
    | 'session-lost'
    | 'failure'

const router = useRouter()
const session = useSession()
const { t } = useI18n()
let pending = loadPendingPasskeyAuthorization()
let disposed = false
const initiatingUserId = session.user?.id || null
const state = ref<SetupState>(pending ? 'loading' : 'missing')
const status = ref<PasskeyAuthorizationStatus | null>(null)
const connected = ref(false)
const errorMessage = ref('')
const freshLoginRequired = ref(false)
const mutationController = ref<AbortController | null>(null)
const expiresAt = computed(() => status.value?.expires_at || '')
const purposeTitle = computed(() => {
    if (pending?.purpose === 'DELETE') return t('passkey.deleteTitle')
    return t('passkey.addTitle')
})
const canReturnToAccount = computed(() => !freshLoginRequired.value && session.authenticated)
const successDescription = computed(() => freshLoginRequired.value
    ? t('passkey.successDescription')
    : canReturnToAccount.value
        ? t('passkey.successSessionDescription')
        : t('passkey.successSignInDescription'))
let eventSource: EventSource | null = null
let pollTimer: number | undefined
let reconnectTimer: number | undefined
let checking = false
let checkAgain = false
let mutationRunning = false
let authorizedHere = false
let updatesPaused = false

function validDetails(value: PasskeyAuthorizationDetails) {
    return Boolean(value
        && pending
        && value.purpose === pending.purpose
        && Array.isArray(value.target_credentials)
        && value.target_credentials.every((target) => typeof target.device_identifier === 'string'
            && target.device_identifier.trim().length > 0)
        && value.target_credentials.length === pending.target_credential_row_ids.length
        && value.expires_at
        && !Number.isNaN(new Date(value.expires_at).getTime()))
}

function validStatus(value: PasskeyAuthorizationStatus) {
    return Boolean(value
        && pending
        && value.purpose === pending.purpose
        && typeof value.status === 'string'
        && typeof value.continue_here === 'boolean'
        && typeof value.cancel_here === 'boolean'
        && value.expires_at
        && !Number.isNaN(new Date(value.expires_at).getTime()))
}

function isExpired(value: PasskeyAuthorizationStatus) {
    return ['EXPIRED', 'SUPERSEDED', 'FEATURE_DISABLED'].includes(value.status)
        || new Date(value.expires_at).getTime() <= Date.now()
}

function stopUpdates() {
    eventSource?.close()
    eventSource = null
    if (pollTimer !== undefined) window.clearInterval(pollTimer)
    pollTimer = undefined
    if (reconnectTimer !== undefined) window.clearTimeout(reconnectTimer)
    reconnectTimer = undefined
    connected.value = false
}

function pauseUpdates() {
    updatesPaused = true
    checkAgain = false
    stopUpdates()
}

function finishAs(next: 'success' | 'expired' | 'session-lost') {
    if (next === 'success'
            && initiatingUserId
            && pending?.purpose === 'ADD') {
        markPasskeyOnboardingShown(initiatingUserId)
    }
    stopUpdates()
    clearPendingPasskeyAuthorization()
    state.value = next
    if (next === 'session-lost' || next === 'success' && freshLoginRequired.value) session.clear()
}

function transferToLinkBrowser() {
    stopUpdates()
    clearPendingPasskeyAuthorization()
    pending = null
    state.value = 'transferred'
}

async function runMutation() {
    if (disposed || !pending || mutationRunning) return
    mutationRunning = true
    state.value = 'starting'
    errorMessage.value = ''
    await nextTick()
    if (disposed) { mutationRunning = false; return }
    const controller = new AbortController()
    mutationController.value = controller
    try {
        const result = await runAuthorizedPasskeyMutation(pending, controller.signal)
        freshLoginRequired.value = result.fresh_login_required
        finishAs('success')
    } catch (error: any) {
        if (controller.signal.aborted) return
        errorMessage.value = isPasskeyCancellation(error)
            ? t('passkey.ceremonyCancelled')
            : error?.message || String(error)
        state.value = isPasskeyCancellation(error) ? 'cancelled' : 'failure'
        pauseUpdates()
    } finally {
        if (mutationController.value === controller) mutationController.value = null
        mutationRunning = false
    }
}

async function continueAndRun() {
    if (disposed || !pending || mutationRunning) return
    mutationRunning = true
    state.value = 'starting'
    errorMessage.value = ''
    await nextTick()
    try {
        const authorized = await continuePasskeyAuthorization(
            pending.authorization_id,
            pending.continuation_token
        )
        if (disposed) { mutationRunning = false; return }
        if (!validDetails(authorized)) throw new Error(t('error.invalidResponse'))
        pending = replacePendingPasskeyContinuationToken(
            pending,
            authorized.continuation_token
        )
        authorizedHere = true
    } catch (error: any) {
        mutationRunning = false
        if (error instanceof ApiError && error.status === 401) {
            finishAs('session-lost')
            return
        }
        errorMessage.value = error?.message || String(error)
        state.value = 'failure'
        pauseUpdates()
        return
    }
    mutationRunning = false
    await runMutation()
}

async function applyStatus(next: PasskeyAuthorizationStatus) {
    if (disposed || updatesPaused) return
    if (!validStatus(next)) throw new Error(t('error.invalidResponse'))
    status.value = next
    if (next.cancel_here) {
        transferToLinkBrowser()
        return
    }
    if (isExpired(next)) {
        finishAs('expired')
        return
    }
    if (next.status === 'EMAIL_PENDING') {
        state.value = 'waiting'
        return
    }
    if (next.status === 'EMAIL_VERIFIED') {
        if (next.continue_here) await continueAndRun()
        else throw new Error(t('error.invalidResponse'))
        return
    }
    if (next.status === 'AUTHORIZED') {
        if (next.continue_here || authorizedHere) await runMutation()
        else throw new Error(t('error.invalidResponse'))
        return
    }
    if (next.status === 'COMPLETED') {
        finishAs('success')
        return
    }
    throw new Error(t('error.invalidResponse'))
}

async function recheckStatus() {
    if (disposed || !pending
            || updatesPaused
            || mutationRunning
            || ['success', 'expired', 'session-lost'].includes(state.value)) return
    if (checking) {
        checkAgain = true
        return
    }
    checking = true
    try {
        const next = await loadPasskeyAuthorizationStatus(pending.authorization_id)
        await applyStatus(next)
    } catch (error: any) {
        if (disposed) return
        if (error instanceof ApiError && error.status === 401) {
            finishAs('session-lost')
        } else {
            errorMessage.value = error?.message || String(error)
            if (state.value === 'loading') state.value = 'failure'
        }
    } finally {
        checking = false
        if (checkAgain && !updatesPaused) {
            checkAgain = false
            void recheckStatus()
        } else {
            checkAgain = false
        }
    }
}

function openEventStream() {
    if (!pending || updatesPaused || eventSource) return
    const source = new EventSource('/api/auth/passkeys/authorization/stream')
    eventSource = source
    const durableRecheck = () => void recheckStatus()
    const authorizationUpdated = (event: MessageEvent) => {
        try {
            const data = JSON.parse(event.data || '{}')
            if (data?.cancel_here === true) {
                transferToLinkBrowser()
                return
            }
        } catch {
        }
        durableRecheck()
    }
    source.onopen = () => {
        if (eventSource !== source) return
        connected.value = true
        durableRecheck()
    }
    source.onerror = () => {
        if (eventSource !== source) return
        source.close()
        eventSource = null
        connected.value = false
        durableRecheck()
        if (reconnectTimer === undefined && !updatesPaused) {
            reconnectTimer = window.setTimeout(() => {
                reconnectTimer = undefined
                openEventStream()
            }, 30000)
        }
    }
    source.addEventListener('passkey-authorization-updated', authorizationUpdated)
    source.addEventListener('connected', durableRecheck)
}

function startUpdates() {
    if (!pending || updatesPaused) return
    openEventStream()
    if (pollTimer === undefined) {
        pollTimer = window.setInterval(() => void recheckStatus(), 15000)
    }
}

async function retry() {
    updatesPaused = false
    errorMessage.value = ''
    if (authorizedHere || status.value?.status === 'AUTHORIZED' && status.value.continue_here) {
        await runMutation()
        return
    }
    state.value = 'loading'
    startUpdates()
    await recheckStatus()
}

function cancelSetup() {
    mutationController.value?.abort()
    clearPendingPasskeyAuthorization()
    stopUpdates()
    void router.replace({ path: '/profile', query: { section: 'account' } })
}

function returnAfterSuccess() {
    void router.replace(canReturnToAccount.value
        ? { path: '/profile', query: { section: 'account' } }
        : '/login')
}

function returnToLogin() {
    clearPendingPasskeyAuthorization()
    stopUpdates()
    session.clear()
    void router.replace('/login')
}

onMounted(() => {
    if (!pending) return
    startUpdates()
    void recheckStatus()
})

onBeforeUnmount(() => {
    disposed = true
    updatesPaused = true
    mutationController.value?.abort()
    stopUpdates()
})
</script>

<template>
    <PublicAuthLayout verification class="passkey-setup-page" copy-class="passkey-setup-copy" card-class="passkey-setup-card" :title="purposeTitle" :description="t('passkey.setupDescription')">
            <div class="passkey-setup-content">
                <span class="section-kicker">{{ t('passkey.kicker') }}</span>

                <div v-if="state === 'loading'" class="passkey-flow-state">
                    <span class="verification-progress" aria-hidden="true"></span>
                    <h1>{{ t('passkey.loadingSetup') }}</h1>
                </div>

                <div v-else-if="state === 'waiting'" class="passkey-flow-state waiting-state">
                    <span class="verification-progress" aria-hidden="true"></span>
                    <h1>{{ t('passkey.waitingTitle') }}</h1>
                    <p>{{ t('passkey.waitingDescription') }}</p>
                    <div class="passkey-flow-meta">
                        <span><n-icon><TimeOutline /></n-icon>{{ t('passkey.expiresAt', { time: formatDateTime(expiresAt) }) }}</span>
                        <span class="passkey-connection" :data-connected="connected">
                            <i aria-hidden="true"></i>{{ connected ? t('passkey.liveConnected') : t('passkey.liveReconnecting') }}
                        </span>
                    </div>
                    <div class="passkey-flow-actions">
                        <n-button secondary @click="recheckStatus">
                            <template #icon><n-icon><RefreshOutline /></n-icon></template>
                            {{ t('common.refresh') }}
                        </n-button>
                        <n-button text @click="cancelSetup">{{ t('passkey.cancelSetup') }}</n-button>
                    </div>
                </div>

                <div v-else-if="state === 'transferred'" class="passkey-flow-state passkey-flow-transferred">
                    <span class="passkey-flow-icon" aria-hidden="true"><n-icon><MailOutline /></n-icon></span>
                    <h1>{{ t('passkey.localCreationCancelledTitle') }}</h1>
                    <p>{{ t('passkey.localCreationCancelledDescription') }}</p>
                </div>

                <div v-else-if="state === 'starting'" class="passkey-flow-state starting-state">
                    <span class="verification-progress" aria-hidden="true"></span>
                    <h1>{{ t('passkey.startingTitle') }}</h1>
                    <p>{{ t('passkey.startingDescription') }}</p>
                </div>

                <div v-else-if="state === 'success'" class="passkey-flow-state success-state">
                    <VerificationStatusMark status="success" />
                    <h1>{{ t('passkey.successTitle') }}</h1>
                    <p>{{ successDescription }}</p>
                    <n-button type="primary" size="large" @click="returnAfterSuccess">
                        {{ canReturnToAccount ? t('passkey.returnToAccount') : t('passkey.returnToLogin') }}
                    </n-button>
                </div>

                <div v-else class="passkey-flow-state error-state">
                    <VerificationStatusMark status="error" />
                    <h1 v-if="state === 'cancelled'">{{ t('passkey.cancelledTitle') }}</h1>
                    <h1 v-else-if="state === 'expired'">{{ t('passkey.expiredTitle') }}</h1>
                    <h1 v-else-if="state === 'missing'">{{ t('passkey.missingTitle') }}</h1>
                    <h1 v-else-if="state === 'session-lost'">{{ t('passkey.sessionLostTitle') }}</h1>
                    <h1 v-else>{{ t('passkey.failureTitle') }}</h1>
                    <p v-if="state === 'expired'">{{ t('passkey.expiredDescription') }}</p>
                    <p v-else-if="state === 'missing'">{{ t('passkey.missingDescription') }}</p>
                    <p v-else-if="state === 'session-lost'">{{ t('passkey.sessionLostDescription') }}</p>
                    <n-alert v-else-if="errorMessage" type="error" :show-icon="false">{{ errorMessage }}</n-alert>
                    <div class="passkey-flow-actions">
                        <n-button v-if="state === 'cancelled' || state === 'failure'" type="primary" @click="retry">{{ t('common.retry') }}</n-button>
                        <n-button v-if="state === 'session-lost'" type="primary" @click="returnToLogin">{{ t('passkey.returnToLogin') }}</n-button>
                        <n-button v-else secondary @click="cancelSetup">{{ t('passkey.backToSecurity') }}</n-button>
                    </div>
                </div>
            </div>
    </PublicAuthLayout>
</template>
