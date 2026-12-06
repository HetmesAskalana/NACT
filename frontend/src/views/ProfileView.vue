<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useMessage, type FormInst, type FormRules } from 'naive-ui'
import { useRoute, useRouter } from 'vue-router'
import {
    CloseOutline,
    CreateOutline,
    KeyOutline,
    LockClosedOutline,
    MailOutline,
    NotificationsOutline,
    PersonOutline,
    TimeOutline
} from '@vicons/ionicons5'
import { api } from '../api/http'
import AccountValidationInput from '../components/AccountValidationInput.vue'
import PasswordRequirementsInput from '../components/PasswordRequirementsInput.vue'
import PageLoadState from '../components/PageLoadState.vue'
import { useSlidingIndicator } from '../composables/useSlidingIndicator'
import { formatDateTime, useI18n } from '../i18n'
import { PERMISSIONS, useSession } from '../stores/session'
import {
    passkeyBackupLabel,
    passkeyStatusLabel,
    passkeyTransportLabel,
    userStatusLabel
} from '../i18n/labels'
import {
    accountRules,
    limits,
    matchingRule,
    predicateRule,
    requiredRule,
    validateForm,
    validOptionalText
} from '../validation'
import {
    isPasskeyFeatureDisabled,
    loadPasskeyInventory,
    loadPasskeyCapabilities,
    passkeysSupported,
    persistPendingPasskeyAuthorization,
    requestPasskeyAuthorization,
    type PasskeyCredential,
    type PasskeyChangePurpose,
    updatePasskeyNote
} from '../webauthn'

const message = useMessage()
const session = useSession()
const route = useRoute()
const router = useRouter()
const { locale, t } = useI18n()
type ProfileSection = 'basic' | 'account' | 'notifications'
const section = ref<ProfileSection>('basic')
const { containerRef: menuRef, indicatorStyle: menuIndicatorStyle } = useSlidingIndicator(section, 'button.active')
const profile = ref<any>({})
const notificationSettings = ref<any>({})
const basicForm = ref({ display_name: '' })
const emailForm = ref({ email: '', current_password: '' })
const emailLinkLoading = ref(false)
const profileLoading = ref(true)
const basicSaving = ref(false)
const passwordSaving = ref(false)
const notificationsSaving = ref(false)
const passkeyLoading = ref(false)
const passkeyCredentials = ref<PasskeyCredential[]>([])
const passkeyMaxCredentials = ref(10)
const passkeyInactivityThresholdDays = ref(180)
const passkeyFeatureState = ref<'loading' | 'ready' | 'unsupported' | 'disabled' | 'error'>('loading')
const passkeyStateMessage = ref('')
const passkeyChangeForm = ref({ password: '' })
const passkeyChangeDialog = ref(false)
const passkeyNeedsPassword = ref(false)
const passkeyChangePurpose = ref<PasskeyChangePurpose>('ADD')
const selectedPasskeyIds = ref<number[]>([])
const passkeyDeleteTargets = ref<PasskeyCredential[]>([])
const passkeyNoteDialog = ref(false)
const passkeyNoteTarget = ref<PasskeyCredential | null>(null)
const passkeyNoteForm = ref({ note: '' })
const passkeyNoteSaving = ref(false)
const passwordForm = ref({ current_password: '', new_password: '', repeat_password: '' })
const basicFormRef = ref<FormInst | null>(null)
const emailFormRef = ref<FormInst | null>(null)
const passwordFormRef = ref<FormInst | null>(null)
const notificationFormRef = ref<FormInst | null>(null)
const passkeyChangeFormRef = ref<FormInst | null>(null)
const passkeyNoteFormRef = ref<FormInst | null>(null)
const emailValidationAttempted = ref(false)
const passwordValidationAttempted = ref(false)
const passkeyValidationAttempted = ref(false)
const passkeyNoteValidationAttempted = ref(false)
const basicRules = computed<FormRules>(() => ({ display_name: accountRules(t).displayName }))
const emailRules = computed<FormRules>(() => ({
    email: accountRules(t).email,
    current_password: accountRules(t).optionalCurrentPassword
}))
const passwordRules = computed<FormRules>(() => ({
    current_password: accountRules(t).optionalCurrentPassword,
    new_password: accountRules(t).password,
    repeat_password: [
        requiredRule(t('validation.confirmationRequired')),
        matchingRule(() => passwordForm.value.new_password, t('validation.passwordMismatch'))
    ]
}))
const notificationRules = computed<FormRules>(() => ({
    digest_interval_minutes: [predicateRule(
        (value) => Number.isInteger(value) && Number(value) >= 1 && Number(value) <= 1440,
        t('profile.digestIntervalPlaceholder'),
        ['change', 'blur']
    )]
}))
const passkeyChangeRules = computed<FormRules>(() => ({
    password: passkeyNeedsPassword.value ? accountRules(t).optionalCurrentPassword : []
}))
const passkeyNoteRules = computed<FormRules>(() => ({
    note: [predicateRule(
        (value) => validOptionalText(value, limits.passkeyNote, false),
        t('validation.passkeyNoteInvalid')
    )]
}))
const digestLabel = computed(() => t('profile.digestPolicy'))
const accountType = computed(() => {
    if (session.isSuper) return t('account.superAdmin')
    if (session.permissionCodes.some((code) => code.startsWith('PERM_USER_') || code.startsWith('PERM_TASK_VIEW_ALL'))) return t('account.admin')
    return t('account.regularUser')
})
const canConfigureNotifications = computed(() => session.hasPermission(PERMISSIONS.PERM_NOTIFICATION_CONFIG_OWN))
const validSections = computed<ProfileSection[]>(() => canConfigureNotifications.value
    ? ['basic', 'account', 'notifications'] : ['basic', 'account'])
const emailNotificationLockReason = computed(() => t('profile.emailNotificationLocked'))
const canUseEmailNotifications = computed(() => Boolean(profile.value.email_verified || notificationSettings.value.email_verified))
const passkeyFeatureAvailable = computed(() => passkeyFeatureState.value === 'ready'
    || passkeyFeatureState.value === 'unsupported')
const canAddPasskey = computed(() => passkeyFeatureState.value === 'ready'
    && Boolean(profile.value.email_verified)
    && passkeyCredentials.value.length < passkeyMaxCredentials.value)
const stalePasskeys = computed(() => passkeyCredentials.value.filter((credential) => credential.inactive_180_days))
const selectedPasskeys = computed(() => {
    const selected = new Set(selectedPasskeyIds.value)
    return passkeyCredentials.value.filter((credential) => selected.has(credential.id))
})
const passkeyDialogTitle = computed(() => {
    if (passkeyChangePurpose.value === 'DELETE') return t('passkey.deleteTitle')
    return t('passkey.addTitle')
})
const passkeyNoteEditorLabel = computed(() => t('profile.editPasskeyNoteFor', {
    device: passkeyNoteTarget.value?.device_identifier || t('common.notAvailable')
}))
const passkeyNoteInputLabel = computed(() => t('profile.passkeyNoteFor', {
    device: passkeyNoteTarget.value?.device_identifier || t('common.notAvailable')
}))
const notificationPolicyOptions = computed(() => [
    { label: digestLabel.value, value: 'DIGEST' },
    { label: t('profile.readyOnly'), value: 'READY_ONLY' },
    { label: t('profile.immediate'), value: 'IMMEDIATE' },
    { label: t('profile.mailDisabled'), value: 'DISABLED' }
])
function syncSectionFromRoute() {
    const target = String(route.query.section || '')
    if (!target) {
        section.value = 'basic'
        return
    }
    if (target === 'email' || target === 'security') {
        section.value = 'account'
        return
    }
    section.value = validSections.value.includes(target as ProfileSection) ? target as ProfileSection : 'basic'
}

function setSection(target: ProfileSection) {
    section.value = target
    router.replace({ path: '/profile', query: { section: target } }).catch(() => undefined)
}

async function load() {
    const [profileRes, settingsRes] = await Promise.all([
        api('/profile'), canConfigureNotifications.value ? api('/notifications/settings') : Promise.resolve({})
    ])
    profile.value = profileRes
    notificationSettings.value = settingsRes
    basicForm.value.display_name = profile.value.display_name || profile.value.username || ''
    emailForm.value.email = ''
    await session.load()
    await loadPasskeys()
}

async function loadPasskeys() {
    passkeyFeatureState.value = 'loading'
    passkeyStateMessage.value = ''
    try {
        const capabilities = await loadPasskeyCapabilities()
        if (!capabilities.enabled) {
            passkeyFeatureState.value = 'disabled'
            passkeyCredentials.value = []
            return
        }
        const inventory = await loadPasskeyInventory()
        if (!inventory.enabled) {
            passkeyFeatureState.value = 'disabled'
            passkeyCredentials.value = []
            return
        }
        passkeyCredentials.value = inventory.credentials
        const activeIds = new Set(inventory.credentials.map((credential) => credential.id))
        selectedPasskeyIds.value = selectedPasskeyIds.value.filter((id) => activeIds.has(id))
        passkeyMaxCredentials.value = inventory.max_credentials
        passkeyInactivityThresholdDays.value = Number(inventory.inactivity_threshold_days) || 180
        passkeyFeatureState.value = passkeysSupported() ? 'ready' : 'unsupported'
    } catch (error: any) {
        if (isPasskeyFeatureDisabled(error)) {
            passkeyFeatureState.value = 'disabled'
            return
        }
        passkeyFeatureState.value = 'error'
        passkeyStateMessage.value = t('profile.passkeyUnavailable')
    }
}

function openPasskeyChange(purpose: PasskeyChangePurpose) {
    if (purpose === 'DELETE' && selectedPasskeys.value.length === 0) return
    passkeyChangePurpose.value = purpose
    passkeyDeleteTargets.value = purpose === 'DELETE' ? [...selectedPasskeys.value] : []
    passkeyChangeForm.value = { password: '' }
    passkeyNeedsPassword.value = false
    passkeyValidationAttempted.value = false
    passkeyChangeDialog.value = true
}

function closePasskeyChange() {
    if (passkeyLoading.value) return
    passkeyChangeDialog.value = false
    passkeyNeedsPassword.value = false
    passkeyChangeForm.value = { password: '' }
    passkeyDeleteTargets.value = []
}

function togglePasskeySelection(credentialId: number, checked: boolean) {
    const selected = new Set(selectedPasskeyIds.value)
    if (checked) selected.add(credentialId)
    else selected.delete(credentialId)
    selectedPasskeyIds.value = [...selected].sort((left, right) => left - right)
}

async function requestPasskeyChange() {
    if (passkeyLoading.value || !profile.value.email_verified) return
    passkeyValidationAttempted.value = true
    if (!await validateForm(passkeyChangeFormRef)) return
    passkeyLoading.value = true
    try {
        if (passkeyNeedsPassword.value) {
            await api('/auth/passkeys/password-reauthenticate', {
                method: 'POST',
                body: JSON.stringify({ password: passkeyChangeForm.value.password })
            })
            passkeyChangeForm.value.password = ''
            passkeyNeedsPassword.value = false
        }
        const issued = await requestPasskeyAuthorization(
            passkeyChangePurpose.value,
            passkeyDeleteTargets.value.map((credential) => credential.id)
        )
        persistPendingPasskeyAuthorization(
            issued,
            passkeyChangePurpose.value,
            passkeyDeleteTargets.value.map((credential) => credential.id)
        )
        passkeyChangeDialog.value = false
        passkeyChangeForm.value = { password: '' }
        passkeyDeleteTargets.value = []
        await router.push('/passkey-setup')
    } catch (error: any) {
        if (error?.code === 'RECENT_AUTHENTICATION_REQUIRED') {
            passkeyNeedsPassword.value = true
            passkeyValidationAttempted.value = false
        } else {
            message.error(error?.message || String(error))
        }
    } finally {
        passkeyLoading.value = false
    }
}

function openPasskeyNote(credential: PasskeyCredential) {
    passkeyNoteTarget.value = credential
    passkeyNoteForm.value = { note: credential.note || '' }
    passkeyNoteValidationAttempted.value = false
    passkeyNoteDialog.value = true
}

function closePasskeyNote() {
    if (passkeyNoteSaving.value) return
    passkeyNoteDialog.value = false
    passkeyNoteTarget.value = null
    passkeyNoteForm.value = { note: '' }
}

async function savePasskeyNote(clear = false) {
    if (!passkeyNoteTarget.value || passkeyNoteSaving.value) return
    passkeyNoteValidationAttempted.value = true
    if (!clear && !await validateForm(passkeyNoteFormRef)) return
    const note = clear ? null : passkeyNoteForm.value.note.trim() || null
    passkeyNoteSaving.value = true
    try {
        const updated = await updatePasskeyNote(passkeyNoteTarget.value.id, note)
        const credential = passkeyCredentials.value.find((item) => item.id === passkeyNoteTarget.value?.id)
        if (credential) credential.note = updated.note
        message.success(updated.note ? t('profile.passkeyNoteSaved') : t('profile.passkeyNoteCleared'))
        passkeyNoteDialog.value = false
        passkeyNoteForm.value = { note: '' }
    } catch (error: any) {
        message.error(error?.message || String(error))
    } finally {
        passkeyNoteSaving.value = false
        if (!passkeyNoteDialog.value) passkeyNoteTarget.value = null
    }
}

function passkeyTransport(credential: PasskeyCredential) {
    const values = Array.isArray(credential.transports)
        ? credential.transports
        : String(credential.transports || '').split(',')
    const normalized = values.map((value) => value.trim().toLowerCase()).filter(Boolean)
    if (normalized.includes('internal') || normalized.includes('hybrid')) {
        return passkeyTransportLabel(normalized.includes('internal') ? 'INTERNAL' : 'HYBRID')
    }
    if (normalized.some((value) => ['usb', 'nfc', 'ble'].includes(value))) {
        return passkeyTransportLabel('EXTERNAL')
    }
    return passkeyTransportLabel('UNKNOWN')
}

function passkeyBackup(credential: PasskeyCredential) {
    if (!credential.backup_eligible) return passkeyBackupLabel('DEVICE_BOUND')
    return passkeyBackupLabel(credential.backup_state ? 'SYNCED' : 'ELIGIBLE')
}

async function saveBasic() {
    if (profileLoading.value || basicSaving.value || !await validateForm(basicFormRef)) return
    basicSaving.value = true
    try {
        profile.value = await api('/profile/basic', { method: 'PUT', body: JSON.stringify(basicForm.value) })
        await session.load()
        message.success(t('profile.basicSaved'))
    } catch (error: any) {
        message.error(error?.message || String(error))
    } finally {
        basicSaving.value = false
    }
}

async function sendEmailLink() {
    if (profileLoading.value || emailLinkLoading.value) return
    emailValidationAttempted.value = true
    if (!await validateForm(emailFormRef)) return
    emailLinkLoading.value = true
    try {
        await api('/profile/email-link', {
            method: 'POST',
            body: JSON.stringify({
                email: emailForm.value.email,
                current_password: emailForm.value.current_password,
                locale: locale.value
            })
        })
        emailForm.value = { email: '', current_password: '' }
        message.success(t('profile.emailLinkSent'))
    } catch (error: any) {
        message.error(error.message)
    } finally {
        emailLinkLoading.value = false
    }
}

async function updatePassword() {
    if (profileLoading.value || passwordSaving.value) return
    passwordValidationAttempted.value = true
    if (!await validateForm(passwordFormRef)) return
    passwordSaving.value = true
    try {
        await api('/profile/password', {
            method: 'PUT',
            body: JSON.stringify({
                current_password: passwordForm.value.current_password,
                new_password: passwordForm.value.new_password
            })
        })
        passwordForm.value = { current_password: '', new_password: '', repeat_password: '' }
        message.success(t('profile.passwordUpdated'))
    } catch (error: any) {
        message.error(error?.message || String(error))
    } finally {
        passwordSaving.value = false
    }
}

function formatTime(value: string | null | undefined) {
    return formatDateTime(value, false, t('common.notRecorded'))
}

async function saveNotifications() {
    if (profileLoading.value || notificationsSaving.value) return
    if (!await validateForm(notificationFormRef)) return
    if (!canUseEmailNotifications.value) {
        notificationSettings.value.email_enabled = false
        notificationSettings.value.ready_notify_immediately = false
        notificationSettings.value.default_task_email_enabled = false
        message.warning(emailNotificationLockReason.value)
        return
    }
    notificationsSaving.value = true
    try {
        notificationSettings.value = await api('/notifications/settings', { method: 'PUT', body: JSON.stringify(notificationSettings.value) })
        message.success(t('profile.notificationsSaved'))
    } catch (error: any) {
        message.error(error?.message || String(error))
    } finally {
        notificationsSaving.value = false
    }
}

watch(() => route.query.section, syncSectionFromRoute)
let disposed = false
onBeforeUnmount(() => { disposed = true })

onMounted(async () => {
    syncSectionFromRoute()
    try {
        await load()
        profileLoading.value = false
    } catch (error: any) {
        if (disposed) return
        message.error(error?.message || String(error))
        if (error.status !== 401 && session.authenticated) {
            await router.replace({ path: '/service-unavailable', query: { next: route.fullPath } })
        }
    }
})
</script>

<template>
    <main class="page admin-layout settings-page">
        <aside ref="menuRef" class="admin-menu">
            <span class="menu-indicator" :style="menuIndicatorStyle" aria-hidden="true"></span>
            <div class="menu-title">{{ t('profile.title') }}</div>
            <button :class="{ active: section === 'basic' }" :aria-current="section === 'basic' ? 'page' : undefined" @click="setSection('basic')">
                <n-icon><PersonOutline /></n-icon><span>{{ t('profile.basic') }}</span>
            </button>
            <button :class="{ active: section === 'account' }" :aria-current="section === 'account' ? 'page' : undefined" @click="setSection('account')">
                <n-icon><LockClosedOutline /></n-icon><span>{{ t('profile.accountSecurity') }}</span>
            </button>
            <button v-if="canConfigureNotifications" :class="{ active: section === 'notifications' }" :aria-current="section === 'notifications' ? 'page' : undefined" @click="setSection('notifications')">
                <n-icon><NotificationsOutline /></n-icon><span>{{ t('profile.notifications') }}</span>
            </button>
        </aside>

        <section class="admin-content" :aria-busy="profileLoading">
            <PageLoadState v-if="profileLoading" />
            <template v-else>
            <section v-if="section === 'basic'" class="panel elevated profile-section-panel">
                <div class="section-head">
                    <div>
                        <span class="section-kicker">{{ t('profile.title') }}</span>
                        <h2>{{ t('profile.basic') }}</h2>
                    </div>
                    <n-tag>{{ userStatusLabel(profile.status) }}</n-tag>
                </div>
                <div class="account-security-stack profile-settings-stack">
                    <section class="security-block profile-basic-block">
                        <header class="security-block-title">
                            <span class="security-block-icon" aria-hidden="true"><n-icon><PersonOutline /></n-icon></span>
                            <h3>{{ t('profile.accountDetails') }}</h3>
                        </header>
                        <div class="security-block-body">
                            <n-form
                                ref="basicFormRef"
                                class="security-form profile-basic-form"
                                :model="basicForm"
                                :rules="basicRules"
                                :disabled="profileLoading"
                                label-placement="top"
                                @submit.prevent="saveBasic"
                            >
                                <n-form-item :label="t('profile.username')">
                                    <n-input :value="profile.username" disabled />
                                </n-form-item>
                                <n-form-item path="display_name" :label="t('profile.displayName')">
                                    <n-input v-model:value="basicForm.display_name" :placeholder="t('placeholder.displayName')" />
                                </n-form-item>
                                <n-form-item :label="t('profile.lastLogin')">
                                    <span class="profile-readonly-value">{{ formatTime(profile.last_login_at) }}</span>
                                </n-form-item>
                                <n-form-item :label="t('profile.accountPermissions')">
                                    <div class="badge-row">
                                        <n-tag :type="session.isSuper ? 'error' : 'info'">{{ accountType }}</n-tag>
                                        <n-tag>{{ t('common.permissionCount', { count: session.permissionCodes.length }) }}</n-tag>
                                    </div>
                                </n-form-item>
                                <div class="security-form-actions">
                                    <n-button attr-type="submit" type="primary" :loading="basicSaving">{{ t('profile.saveBasic') }}</n-button>
                                </div>
                            </n-form>
                        </div>
                    </section>
                </div>
            </section>

            <section v-if="section === 'account'" class="panel elevated account-security-panel">
                <div class="section-head account-security-head">
                    <h2>{{ t('profile.accountSecurity') }}</h2>
                </div>
                <div class="account-security-stack">
                    <section class="security-block security-email-block">
                        <header class="security-block-title">
                            <span class="security-block-icon" aria-hidden="true"><n-icon><MailOutline /></n-icon></span>
                            <h3>{{ t('profile.email') }}</h3>
                        </header>
                        <div class="security-block-body">
                            <div class="security-current-value">
                                <span>{{ t('profile.currentEmail') }}</span>
                                <strong>{{ profile.email || t('profile.notSet') }}</strong>
                                <n-tag size="small" :type="profile.email_verified ? 'success' : 'warning'">
                                    {{ profile.email_verified ? t('profile.verified') : t('profile.unverified') }}
                                </n-tag>
                            </div>
                            <n-form
                                ref="emailFormRef"
                                class="security-form security-email-form"
                                :model="emailForm"
                                :rules="emailRules"
                                :disabled="profileLoading"
                                label-placement="top"
                                @submit.prevent="sendEmailLink"
                            >
                                <n-form-item path="email" :label="t('profile.newEmail')" :show-feedback="false">
                                    <AccountValidationInput
                                        v-model:value="emailForm.email"
                                        :validation-rules="emailRules.email"
                                        :validation-attempted="emailValidationAttempted"
                                        :input-props="{ autocomplete: 'email' }"
                                        :placeholder="t('placeholder.email')"
                                    />
                                </n-form-item>
                                <n-form-item path="current_password" :label="t('profile.currentPassword')" :show-feedback="false">
                                    <AccountValidationInput
                                        v-model:value="emailForm.current_password"
                                        :validation-rules="emailRules.current_password"
                                        :validation-attempted="emailValidationAttempted"
                                        type="password"
                                        show-password-on="click"
                                        :input-props="{ autocomplete: 'current-password' }"
                                        :placeholder="t('profile.currentPassword')"
                                    />
                                </n-form-item>
                                <div class="security-form-actions">
                                    <n-button attr-type="submit" type="primary" :loading="emailLinkLoading">{{ t('profile.sendEmailLink') }}</n-button>
                                </div>
                            </n-form>
                        </div>
                    </section>

                    <section class="security-block security-password-block">
                        <header class="security-block-title">
                            <span class="security-block-icon" aria-hidden="true"><n-icon><LockClosedOutline /></n-icon></span>
                            <h3>{{ t('profile.password') }}</h3>
                        </header>
                        <div class="security-block-body">
                            <n-form
                                ref="passwordFormRef"
                                class="security-form security-password-form"
                                :model="passwordForm"
                                :rules="passwordRules"
                                :disabled="profileLoading"
                                label-placement="top"
                                @submit.prevent="updatePassword"
                            >
                                <n-form-item path="current_password" :label="t('profile.currentPassword')" :show-feedback="false">
                                    <AccountValidationInput
                                        v-model:value="passwordForm.current_password"
                                        :validation-rules="passwordRules.current_password"
                                        :validation-attempted="passwordValidationAttempted"
                                        type="password"
                                        show-password-on="click"
                                        :input-props="{ autocomplete: 'current-password' }"
                                        :placeholder="t('profile.currentPassword')"
                                    />
                                </n-form-item>
                                <n-form-item path="new_password" :label="t('login.newPassword')" :show-feedback="false">
                                    <PasswordRequirementsInput
                                        v-model:value="passwordForm.new_password"
                                        :validation-rules="passwordRules.new_password"
                                        :validation-attempted="passwordValidationAttempted"
                                        type="password"
                                        show-password-on="click"
                                        :input-props="{ autocomplete: 'new-password' }"
                                        :placeholder="t('login.newPassword')"
                                    />
                                </n-form-item>
                                <n-form-item path="repeat_password" :label="t('profile.repeatNewPassword')" :show-feedback="false">
                                    <AccountValidationInput
                                        v-model:value="passwordForm.repeat_password"
                                        :validation-rules="passwordRules.repeat_password"
                                        :validation-attempted="passwordValidationAttempted"
                                        type="password"
                                        show-password-on="click"
                                        :input-props="{ autocomplete: 'new-password' }"
                                        :placeholder="t('login.confirmPassword')"
                                    />
                                </n-form-item>
                                <div class="security-form-actions">
                                    <n-button attr-type="submit" type="primary" :loading="passwordSaving">{{ t('profile.updatePassword') }}</n-button>
                                </div>
                            </n-form>
                        </div>
                    </section>

                    <section class="security-block passkey-settings">
                        <header class="security-block-title">
                            <span class="security-block-icon" aria-hidden="true"><n-icon><KeyOutline /></n-icon></span>
                            <h3>{{ t('profile.passkeys') }}</h3>
                        </header>
                        <div class="security-block-body">
                            <div v-if="passkeyFeatureAvailable" class="passkey-toolbar">
                                <span class="passkey-count">
                                    {{ t('profile.passkeyCount', { count: passkeyCredentials.length, max: passkeyMaxCredentials }) }}
                                </span>
                                <div class="passkey-toolbar-actions">
                                    <n-button
                                        v-if="selectedPasskeys.length"
                                        type="error"
                                        secondary
                                        :disabled="!profile.email_verified"
                                        @click="openPasskeyChange('DELETE')"
                                    >{{ t('profile.deleteSelectedPasskeys', { count: selectedPasskeys.length }) }}</n-button>
                                    <n-button
                                        type="primary"
                                        :disabled="!canAddPasskey"
                                        @click="openPasskeyChange('ADD')"
                                    >{{ t('profile.addPasskey') }}</n-button>
                                </div>
                            </div>
                            <n-alert v-if="passkeyFeatureState === 'loading'" type="info" :show-icon="false">
                                {{ t('profile.passkeyLoading') }}
                            </n-alert>
                            <n-alert v-else-if="passkeyFeatureState === 'disabled'" type="info" :show-icon="false">
                                {{ t('profile.passkeyDisabled') }}
                            </n-alert>
                            <n-alert v-else-if="passkeyFeatureState === 'error'" type="error" :show-icon="false">
                                {{ passkeyStateMessage }}
                            </n-alert>
                            <template v-else-if="passkeyFeatureAvailable">
                                <n-alert v-if="passkeyFeatureState === 'unsupported'" type="warning" :show-icon="false">
                                    {{ t('profile.passkeyUnsupported') }}
                                </n-alert>
                                <n-alert v-if="!profile.email_verified" type="warning" :show-icon="false">
                                    {{ t('profile.passkeyVerifiedEmailRequired') }}
                                </n-alert>
                                <n-alert v-if="stalePasskeys.length" class="passkey-stale-warning" type="error" :show-icon="true">
                                    {{ t('profile.passkeyStaleWarning', {
                                        days: passkeyInactivityThresholdDays,
                                        devices: stalePasskeys.map((credential) => credential.device_identifier).join(', ')
                                    }) }}
                                </n-alert>
                                <div v-if="passkeyCredentials.length" class="passkey-list">
                                    <article v-for="credential in passkeyCredentials" :key="credential.id" class="passkey-item">
                                        <n-checkbox
                                            class="passkey-select"
                                            :checked="selectedPasskeyIds.includes(credential.id)"
                                            :disabled="!profile.email_verified"
                                            :aria-label="t('profile.selectPasskeyFor', { device: credential.device_identifier })"
                                            @update:checked="(checked: boolean) => togglePasskeySelection(credential.id, checked)"
                                        />
                                        <div class="passkey-item-copy">
                                            <div class="passkey-item-title">
                                                <strong>{{ credential.device_identifier }}</strong>
                                                <span class="passkey-item-tags">
                                                    <span class="passkey-status">{{ passkeyStatusLabel(credential.status) }}</span>
                                                    <n-tag v-if="credential.inactive_180_days" size="small" type="error">
                                                        {{ t('profile.passkeyInactiveTag', { days: passkeyInactivityThresholdDays }) }}
                                                    </n-tag>
                                                </span>
                                            </div>
                                            <div class="passkey-note-row">
                                                <span class="passkey-note-label">{{ t('profile.passkeyNoteLabel') }}</span>
                                                <span class="passkey-note-value">{{ credential.note || t('profile.passkeyNoNote') }}</span>
                                                <n-tooltip>
                                                    <template #trigger>
                                                        <button
                                                            class="icon-button passkey-note-edit"
                                                            type="button"
                                                            :aria-label="t('profile.editPasskeyNoteFor', { device: credential.device_identifier })"
                                                            @click="openPasskeyNote(credential)"
                                                        >
                                                            <n-icon><CreateOutline /></n-icon>
                                                        </button>
                                                    </template>
                                                    {{ t('profile.editPasskeyNoteFor', { device: credential.device_identifier }) }}
                                                </n-tooltip>
                                            </div>
                                            <dl class="passkey-meta">
                                                <div><dt>{{ t('profile.passkeyCreatedLabel') }}</dt><dd>{{ formatTime(credential.created_at) }}</dd></div>
                                                <div><dt>{{ t('profile.passkeyLastUsedLabel') }}</dt><dd>{{ formatTime(credential.last_used_at) }}</dd></div>
                                                <div><dt>{{ t('profile.passkeyLastActivityLabel') }}</dt><dd>{{ formatTime(credential.last_activity_at) }}</dd></div>
                                                <div><dt>{{ t('profile.passkeyTransportLabel') }}</dt><dd>{{ passkeyTransport(credential) }}</dd></div>
                                                <div><dt>{{ t('profile.passkeyBackupLabel') }}</dt><dd>{{ passkeyBackup(credential) }}</dd></div>
                                            </dl>
                                        </div>
                                    </article>
                                </div>
                                <p v-else class="passkey-empty">{{ t('profile.noPasskeys') }}</p>
                            </template>
                        </div>
                    </section>
                </div>
            </section>

            <section v-if="section === 'notifications'" class="panel elevated profile-section-panel">
                <div class="section-head">
                    <div>
                        <span class="section-kicker">{{ t('profile.title') }}</span>
                        <h2>{{ t('profile.notifications') }}</h2>
                    </div>
                </div>
                <n-form
                    ref="notificationFormRef"
                    class="profile-notification-form"
                    :model="notificationSettings"
                    :rules="notificationRules"
                    :disabled="profileLoading"
                    label-placement="top"
                    @submit.prevent="saveNotifications"
                >
                    <div class="account-security-stack profile-settings-stack">
                        <section class="security-block">
                            <header class="security-block-title">
                                <span class="security-block-icon" aria-hidden="true"><n-icon><MailOutline /></n-icon></span>
                                <h3>{{ t('profile.notificationDelivery') }}</h3>
                            </header>
                            <div class="security-block-body notification-settings-grid">
                                <n-form-item
                                    :label="t('profile.emailNotifications')"
                                    :label-props="{ id: 'notification-email-enabled-label', for: 'notification-email-enabled' }"
                                >
                                    <n-tooltip :disabled="canUseEmailNotifications">
                                        <template #trigger>
                                            <span class="switch-tooltip">
                                                <n-switch
                                                    id="notification-email-enabled"
                                                    v-model:value="notificationSettings.email_enabled"
                                                    aria-labelledby="notification-email-enabled-label"
                                                    :disabled="!canUseEmailNotifications"
                                                />
                                            </span>
                                        </template>
                                        {{ emailNotificationLockReason }}
                                    </n-tooltip>
                                </n-form-item>
                                <n-form-item v-if="notificationSettings.email_enabled" :label="t('profile.emailPolicy')">
                                    <n-select v-model:value="notificationSettings.email_policy" :disabled="!canUseEmailNotifications" :options="notificationPolicyOptions" />
                                </n-form-item>
                            </div>
                        </section>
                        <section v-if="notificationSettings.email_enabled && notificationSettings.email_policy === 'DIGEST'" class="security-block">
                            <header class="security-block-title">
                                <span class="security-block-icon" aria-hidden="true"><n-icon><TimeOutline /></n-icon></span>
                                <h3>{{ t('profile.digestSchedule') }}</h3>
                            </header>
                            <div class="security-block-body notification-settings-grid">
                                <n-form-item path="digest_interval_minutes" :label="t('profile.digestInterval')">
                                    <div class="notification-field">
                                        <n-input-number
                                            v-model:value="notificationSettings.digest_interval_minutes"
                                            :min="1"
                                            :max="1440"
                                            :disabled="!canUseEmailNotifications"
                                            :placeholder="t('profile.digestIntervalPlaceholder')"
                                        >
                                            <template #suffix>{{ t('profile.minutesUnit') }}</template>
                                        </n-input-number>
                                    </div>
                                </n-form-item>
                                <n-form-item
                                    :label="t('profile.readyImmediate')"
                                    :label-props="{ id: 'notification-ready-immediate-label', for: 'notification-ready-immediate' }"
                                >
                                    <n-tooltip :disabled="canUseEmailNotifications">
                                        <template #trigger>
                                            <span class="switch-tooltip">
                                                <n-switch
                                                    id="notification-ready-immediate"
                                                    v-model:value="notificationSettings.ready_notify_immediately"
                                                    aria-labelledby="notification-ready-immediate-label"
                                                    :disabled="!canUseEmailNotifications"
                                                />
                                            </span>
                                        </template>
                                        {{ emailNotificationLockReason }}
                                    </n-tooltip>
                                </n-form-item>
                            </div>
                        </section>
                        <section v-if="notificationSettings.email_enabled" class="security-block">
                            <header class="security-block-title">
                                <span class="security-block-icon" aria-hidden="true"><n-icon><NotificationsOutline /></n-icon></span>
                                <h3>{{ t('profile.newTaskNotifications') }}</h3>
                            </header>
                            <div class="security-block-body notification-settings-grid">
                                <n-form-item
                                    :label="t('profile.defaultTaskMail')"
                                    :label-props="{ id: 'notification-default-task-label', for: 'notification-default-task' }"
                                >
                                    <n-tooltip :disabled="canUseEmailNotifications">
                                        <template #trigger>
                                            <span class="switch-tooltip">
                                                <n-switch
                                                    id="notification-default-task"
                                                    v-model:value="notificationSettings.default_task_email_enabled"
                                                    aria-labelledby="notification-default-task-label"
                                                    :disabled="!canUseEmailNotifications"
                                                />
                                            </span>
                                        </template>
                                        {{ emailNotificationLockReason }}
                                    </n-tooltip>
                                </n-form-item>
                            </div>
                        </section>
                    </div>
                    <div class="security-form-actions notification-save-actions">
                        <n-button attr-type="submit" type="primary" :loading="notificationsSaving" :disabled="!canUseEmailNotifications">{{ t('profile.saveNotifications') }}</n-button>
                    </div>
                </n-form>
            </section>
            </template>
        </section>

        <n-modal v-model:show="passkeyChangeDialog" :mask-closable="!passkeyLoading" :close-on-esc="!passkeyLoading">
            <div class="dialog-card dialog-compact" role="dialog" aria-modal="true" :aria-label="passkeyDialogTitle">
                <div class="dialog-head">
                    <div>
                        <span class="section-kicker">{{ t('passkey.kicker') }}</span>
                        <h2>{{ passkeyDialogTitle }}</h2>
                    </div>
                    <button class="icon-button" type="button" :disabled="passkeyLoading" :aria-label="t('common.close')" :title="t('common.close')" @click="closePasskeyChange">
                        <n-icon><CloseOutline /></n-icon>
                    </button>
                </div>
                <n-form ref="passkeyChangeFormRef" :model="passkeyChangeForm" :rules="passkeyChangeRules" :disabled="passkeyLoading" label-placement="top" @submit.prevent="requestPasskeyChange">
                    <n-alert :type="passkeyChangePurpose === 'DELETE' ? 'warning' : 'info'" :show-icon="false">
                        <template v-if="passkeyChangePurpose === 'ADD'">{{ t('profile.passkeyAddConfirmation') }}</template>
                        <template v-else>
                            {{ t('profile.passkeyBulkDeleteWarning', {
                                count: passkeyDeleteTargets.length,
                                devices: passkeyDeleteTargets.map((credential) => credential.device_identifier).join(', ')
                            }) }}
                        </template>
                    </n-alert>
                    <template v-if="passkeyNeedsPassword">
                        <n-alert type="info" :show-icon="false">
                            {{ t('profile.passkeyRecentAuth') }}
                        </n-alert>
                        <n-form-item path="password" :label="t('profile.currentPassword')" :show-feedback="false">
                            <AccountValidationInput
                                v-model:value="passkeyChangeForm.password"
                                :validation-rules="passkeyChangeRules.password"
                                :validation-attempted="passkeyValidationAttempted"
                                type="password"
                                show-password-on="click"
                                :input-props="{ autocomplete: 'current-password' }"
                                :placeholder="t('profile.currentPassword')"
                            />
                        </n-form-item>
                    </template>
                    <div class="dialog-actions">
                        <n-button :disabled="passkeyLoading" @click="closePasskeyChange">{{ t('common.cancel') }}</n-button>
                        <n-button attr-type="submit" :type="passkeyChangePurpose === 'DELETE' ? 'error' : 'primary'" :loading="passkeyLoading">
                            {{ t('profile.sendPasskeyAuthorization') }}
                        </n-button>
                    </div>
                </n-form>
            </div>
        </n-modal>

        <n-modal v-model:show="passkeyNoteDialog" :mask-closable="!passkeyNoteSaving" :close-on-esc="!passkeyNoteSaving">
            <div class="dialog-card dialog-compact" role="dialog" aria-modal="true" :aria-label="passkeyNoteEditorLabel">
                <div class="dialog-head">
                    <div>
                        <span class="section-kicker">{{ t('passkey.kicker') }}</span>
                        <h2>{{ t('profile.editPasskeyNote') }}</h2>
                    </div>
                    <button class="icon-button" type="button" :disabled="passkeyNoteSaving" :aria-label="t('common.close')" :title="t('common.close')" @click="closePasskeyNote">
                        <n-icon><CloseOutline /></n-icon>
                    </button>
                </div>
                <div class="passkey-note-device">{{ passkeyNoteTarget?.device_identifier }}</div>
                <n-form ref="passkeyNoteFormRef" :model="passkeyNoteForm" :rules="passkeyNoteRules" :disabled="passkeyNoteSaving" label-placement="top" @submit.prevent="savePasskeyNote(false)">
                    <n-form-item
                        path="note"
                        :label="passkeyNoteInputLabel"
                        :label-props="{ id: 'passkey-note-input-label', for: 'passkey-note-input' }"
                        :show-feedback="false"
                    >
                        <AccountValidationInput
                            v-model:value="passkeyNoteForm.note"
                            :validation-rules="passkeyNoteRules.note"
                            :validation-attempted="passkeyNoteValidationAttempted"
                            :input-props="{ id: 'passkey-note-input', 'aria-labelledby': 'passkey-note-input-label' }"
                            :maxlength="128"
                            autofocus
                        />
                    </n-form-item>
                    <div class="dialog-actions dialog-actions-split">
                        <n-button secondary :disabled="passkeyNoteSaving || !passkeyNoteTarget?.note" @click="savePasskeyNote(true)">{{ t('profile.clearPasskeyNote') }}</n-button>
                        <span class="dialog-action-group">
                            <n-button :disabled="passkeyNoteSaving" @click="closePasskeyNote">{{ t('common.cancel') }}</n-button>
                            <n-button attr-type="submit" type="primary" :loading="passkeyNoteSaving">{{ t('common.save') }}</n-button>
                        </span>
                    </div>
                </n-form>
            </div>
        </n-modal>
    </main>
</template>
