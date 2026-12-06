<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useMessage } from 'naive-ui'
import { useRouter } from 'vue-router'
import PublicAuthLayout from '../components/PublicAuthLayout.vue'
import { markPasskeyOnboardingShown } from '../browserPreferences'
import { useI18n } from '../i18n'
import { useSession } from '../stores/session'
import {
    isPasskeyFeatureDisabled,
    loadPasskeyCapabilities,
    passkeysSupported,
    persistPendingPasskeyAuthorization,
    requestPasskeyAuthorization
} from '../webauthn'

type OnboardingStep = 'loading' | 'consent'

const router = useRouter()
const session = useSession()
const message = useMessage()
const { t } = useI18n()
const step = ref<OnboardingStep>('loading')
const loading = ref(false)

function emailVerified() {
    return Boolean(session.user?.emailVerified ?? session.user?.email_verified)
}

function decline() {
    void router.replace('/tasks')
}

async function accept() {
    if (loading.value) return
    loading.value = true
    try {
        const issued = await requestPasskeyAuthorization('ADD')
        persistPendingPasskeyAuthorization(issued, 'ADD')
        await router.replace('/passkey-setup')
    } catch (error: any) {
        if (isPasskeyFeatureDisabled(error)) {
            await router.replace('/tasks')
        } else {
            message.error(error?.message || String(error))
        }
    } finally {
        loading.value = false
    }
}

onMounted(async () => {
    const userId = session.user?.id
    if (!userId || !emailVerified() || !passkeysSupported()) {
        await router.replace('/tasks')
        return
    }
    markPasskeyOnboardingShown(userId)
    try {
        const capabilities = await loadPasskeyCapabilities()
        if (!capabilities.enabled) {
            await router.replace('/tasks')
            return
        }
        step.value = 'consent'
    } catch {
        await router.replace('/tasks')
    }
})
</script>

<template>
    <PublicAuthLayout verification class="passkey-onboarding-page" copy-class="passkey-onboarding-copy" card-class="passkey-onboarding-card" :title="t('passkeyOnboarding.pageTitle')" :description="t('passkeyOnboarding.pageDescription')">
            <div class="passkey-onboarding-content">
                <div v-if="step === 'loading'" class="passkey-onboarding-loading">
                    <span class="verification-progress" aria-hidden="true"></span>
                    <span>{{ t('passkeyOnboarding.loading') }}</span>
                </div>
                <template v-else-if="step === 'consent'">
                    <span class="section-kicker">{{ t('passkey.kicker') }}</span>
                    <h1>{{ t('passkeyOnboarding.title') }}</h1>
                    <p>{{ t('passkeyOnboarding.description') }}</p>
                    <p class="passkey-onboarding-note">{{ t('passkeyOnboarding.profileAvailable') }}</p>
                    <div class="passkey-onboarding-actions">
                        <n-button type="primary" size="large" :loading="loading" @click="accept">{{ t('passkeyOnboarding.accept') }}</n-button>
                        <n-button secondary size="large" :disabled="loading" @click="decline">{{ t('passkeyOnboarding.decline') }}</n-button>
                    </div>
                </template>
            </div>
    </PublicAuthLayout>
</template>
