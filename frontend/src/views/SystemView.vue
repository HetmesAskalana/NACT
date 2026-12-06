<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useMessage, type FormInst, type FormRules } from 'naive-ui'
import { CloseOutline, MailOutline, PulseOutline, ShieldCheckmarkOutline } from '@vicons/ionicons5'
import { api } from '../api/http'
import PageLoadState from '../components/PageLoadState.vue'
import { useSlidingIndicator } from '../composables/useSlidingIndicator'
import { formatDateTime, translateForLocale, useI18n } from '../i18n'
import { caModeLabel, issuerStatusLabel, pkiWarningLabel } from '../i18n/labels'
import { PERMISSIONS, useSession } from '../stores/session'
import {
    limits,
    predicateRule,
    requiredRule,
    validateForm,
    validMailbox,
    validOptionalText,
    validPort
} from '../validation'

const message = useMessage()
const route = useRoute()
const router = useRouter()
const session = useSession()
const { locale, t } = useI18n()
type SystemSection = 'overview' | 'smtp' | 'pki'
const canViewOverview = computed(() => session.hasPermission(PERMISSIONS.PERM_CA_CONFIG_VIEW))
const canManageSmtp = computed(() => session.hasPermission(PERMISSIONS.PERM_SYSTEM_CONFIG_MANAGE))
const canViewPkiSection = computed(() => session.hasPermission(PERMISSIONS.PERM_CA_CONFIG_VIEW))
const availableSections = computed<SystemSection[]>(() => [
    canViewOverview.value ? 'overview' : null,
    canManageSmtp.value ? 'smtp' : null,
    canViewPkiSection.value ? 'pki' : null
].filter((value): value is SystemSection => value !== null))
const requestedSection = String(route.query.section || '') as SystemSection
const section = ref<SystemSection>(
    availableSections.value.includes(requestedSection) ? requestedSection : availableSections.value[0] || 'overview'
)
const { containerRef: menuRef, indicatorStyle: menuIndicatorStyle } = useSlidingIndicator(section, 'button.active')
const system = ref<any>({})
const pki = ref<any>({})
const config = ref<any>({
    'smtp.enabled': false,
    'smtp.host': '',
    'smtp.port': 465,
    'smtp.username': '',
    'smtp.password': '',
    'smtp.from': '',
    'smtp.auth': true,
    'smtp.ssl': false,
    'smtp.starttls': false
})
const testMail = ref({ recipient: '', subject: t('system.testSubjectDefault'), body: t('system.testBodyDefault') })
const smtpFormRef = ref<FormInst | null>(null)
const testMailFormRef = ref<FormInst | null>(null)
const smtpFormModel = reactive({
    host: '',
    port: 465 as number | null,
    username: '',
    password: '',
    from: ''
})
const smtpRules = computed<FormRules>(() => ({
    host: [
        ...(config.value['smtp.enabled'] ? [requiredRule(t('validation.smtpHostRequired'))] : []),
        predicateRule(
            (value) => (!config.value['smtp.enabled'] && !String(value || '').trim())
                || (String(value || '').trim().length > 0
                    && validOptionalText(value, limits.smtpText, false)),
            t('validation.smtpHostInvalid')
        )
    ],
    port: [
        predicateRule(
            () => !config.value['smtp.enabled']
                || (smtpFormModel.port !== null && smtpFormModel.port !== undefined),
            t('validation.smtpPortRequired')
        ),
        predicateRule(
            () => (!config.value['smtp.enabled'] && (smtpFormModel.port === null || smtpFormModel.port === undefined))
                || validPort(smtpFormModel.port),
            t('validation.smtpPortInvalid'),
            ['change', 'blur']
        )
    ],
    username: [predicateRule(
        (value) => validOptionalText(value, limits.smtpText, false),
        t('validation.smtpUsernameInvalid')
    )],
    password: [predicateRule(
        (value) => String(value || '').length <= limits.smtpPassword,
        t('validation.smtpPasswordInvalid')
    )],
    from: [
        ...(config.value['smtp.enabled'] ? [requiredRule(t('validation.smtpFromRequired'))] : []),
        predicateRule(
            (value) => (!config.value['smtp.enabled'] && !String(value || '').trim()) || validMailbox(value),
            t('validation.smtpFromInvalid')
        )
    ]
}))
const testMailRules = computed<FormRules>(() => ({
    recipient: [
        requiredRule(t('validation.recipientRequired')),
        predicateRule(validMailbox, t('validation.emailInvalid'))
    ],
    subject: [
        requiredRule(t('validation.subjectRequired')),
        predicateRule(
            (value) => String(value || '').trim().length > 0
                && validOptionalText(value, limits.smtpSubject, false),
            t('validation.subjectInvalid')
        )
    ],
    body: [predicateRule(
        (value) => validOptionalText(value, limits.smtpBody),
        t('validation.bodyInvalid')
    )]
}))
const loading = ref(false)
const initialLoading = ref(true)
let disposed = false
onBeforeUnmount(() => { disposed = true })
const caMaintenanceBusy = ref(false)
const savingSmtp = ref(false)
const sendingTestMail = ref(false)
const activeIssuer = computed(() => {
    const statusIssuer = pki.value.status?.active_issuer || null
    const record = (pki.value.issuers || []).find((issuer: any) =>
        issuer.status === 'ACTIVE' && (!statusIssuer || Number(issuer.id) === Number(statusIssuer.id)))
    return record ? { ...statusIssuer, ...record } : statusIssuer
})
const historicalIssuers = computed<any[]>(() =>
    (pki.value.issuers || []).filter((issuer: any) => issuer.status === 'HISTORICAL')
)
type IssuerTagColumn = 'status' | 'trust' | 'mode'
const issuerTagMeasureRef = ref<HTMLElement | null>(null)
const issuerTagWidths = ref<Record<IssuerTagColumn, number> | null>(null)
const issuerTagMeasurements = computed(() => {
    locale.value
    const entries: Array<{ column: IssuerTagColumn; label: string }> = []
    const seen: Record<IssuerTagColumn, Set<string>> = {
        status: new Set<string>(),
        trust: new Set<string>(),
        mode: new Set<string>()
    }
    const add = (column: IssuerTagColumn, label: string) => {
        if (seen[column].has(label)) return
        seen[column].add(label)
        entries.push({ column, label })
    }
    for (const issuer of historicalIssuers.value) {
        add('status', issuerStatusLabel(issuer.status))
        add('trust', issuerTrustLabel(issuer))
        add('mode', caModeLabel(issuer.mode))
    }
    return entries
})
const issuerTagStyle = computed(() => {
    const widths = issuerTagWidths.value
    if (!widths) return {}
    const groupWidth = widths.status + widths.trust + widths.mode + 14
    return {
        '--issuer-status-tag-width': `${widths.status}px`,
        '--issuer-trust-tag-width': `${widths.trust}px`,
        '--issuer-mode-tag-width': `${widths.mode}px`,
        '--issuer-tag-group-width': `${groupWidth}px`,
        '--issuer-meta-width': `${groupWidth + 203}px`
    }
})
const pkiWarnings = computed(() => pki.value.status?.warnings || [])
const canReloadCustomCa = computed(() => Boolean(pki.value.status?.can_reload_custom_ca))
const canResetSelfManaged = computed(() => Boolean(pki.value.status?.can_reset_self_managed_ca))
const canManageIssuerTrust = computed(() => Boolean(pki.value.can_manage_issuer_trust))
const trustDialogOpen = ref(false)
const trustDialogTarget = ref<any>(null)
const trustDialogAction = ref<'untrust' | 'restore'>('untrust')
const trustSaving = ref(false)
const maintenanceDescription = computed(() => {
    if (canResetSelfManaged.value) return t('system.selfCaMaintenanceDescription')
    if (canReloadCustomCa.value) return t('system.customCaMaintenanceDescription')
    return t('system.noCaMaintenanceAction')
})

function systemStatusLabel(status: string) {
    if (status === 'OK') return t('system.normal')
    if (status === 'ERROR') return t('system.abnormal')
    return t('common.unknown')
}

function systemStatusTagType(status: string) {
    return status === 'OK' ? 'success' : 'error'
}

function formatTime(value: string | null | undefined) {
    return formatDateTime(value, true)
}

function pkiStatusLabel(status: string) {
    if (status === 'OK') return t('system.pkiHealthy')
    if (status === 'WARNING') return t('system.pkiNeedsAttention')
    if (status === 'ERROR') return t('system.pkiUnavailable')
    return t('common.unknown')
}

function pkiStatusTagType(status: string) {
    if (status === 'ERROR') return 'error'
    if (status === 'WARNING') return 'warning'
    return 'success'
}

function issuerDisplayName(issuer: any) {
    const subject = String(issuer?.subject_dn || '')
    const commonName = subject.match(/(?:^|,)CN=([^,]+)/i)?.[1]?.trim()
    return commonName || subject || t('system.unnamedIssuer')
}

function privateKeyEncryptionLabel(issuer: any) {
    if (issuer?.private_key_encrypted === true) return t('system.privateKeyExtraEncrypted')
    if (issuer?.private_key_encrypted === false) return t('system.privateKeyNotExtraEncrypted')
    return t('system.privateKeyProtectionUnknown')
}

function issuerKeyAlgorithmLabel(issuer: any) {
    if (issuer?.uses_ecdsa || issuer?.key_algorithm === 'EC') return 'ECDSA (EC)'
    return issuer?.key_algorithm || t('common.unknown')
}

function syncSmtpForm(source: any) {
    smtpFormModel.host = String(source['smtp.host'] || '')
    smtpFormModel.port = source['smtp.port'] === null || source['smtp.port'] === undefined
        ? null
        : Number(source['smtp.port'])
    smtpFormModel.username = String(source['smtp.username'] || '')
    smtpFormModel.password = ''
    smtpFormModel.from = String(source['smtp.from'] || '')
}

function issuerTrustLabel(issuer: any) {
    return issuer?.trusted ? t('system.issuerTrusted') : t('system.issuerUntrusted')
}

function issuerTrustTagType(issuer: any) {
    return issuer?.trusted ? 'success' : 'error'
}

async function measureIssuerTagWidths() {
    await nextTick()
    const root = issuerTagMeasureRef.value
    if (!root) return
    const widths: Record<IssuerTagColumn, number> = { status: 0, trust: 0, mode: 0 }
    root.querySelectorAll<HTMLElement>('[data-issuer-tag-column]').forEach((element) => {
        const column = element.dataset.issuerTagColumn as IssuerTagColumn
        widths[column] = Math.max(widths[column], Math.ceil(element.getBoundingClientRect().width))
    })
    if (Object.values(widths).every((width) => width > 0)) issuerTagWidths.value = widths
}

function openIssuerTrustDialog(issuer: any, action: 'untrust' | 'restore') {
    trustDialogTarget.value = issuer
    trustDialogAction.value = action
    trustDialogOpen.value = true
}

async function confirmIssuerTrust() {
    if (!trustDialogTarget.value) return
    trustSaving.value = true
    try {
        const trusted = trustDialogAction.value === 'restore'
        const response = await api<any>(`/admin/pki/issuers/${trustDialogTarget.value.id}/trust`, {
            method: 'PUT',
            body: JSON.stringify({ trusted })
        })
        trustDialogOpen.value = false
        if (trusted) {
            message.success(t('system.issuerTrustRestored'))
        } else {
            message.success(
                t('system.issuerMarkedUntrusted', {
                    count: response.result?.invalidated_package_links ?? 0
                })
            )
        }
        await load()
    } catch (error: any) {
        message.error(error?.message || String(error))
    } finally {
        trustSaving.value = false
    }
}

async function load() {
    if (loading.value) return
    loading.value = true
    try {
        const [overview, issuer, smtp] = await Promise.all([
            canViewOverview.value ? api('/admin/system') : null,
            canViewPkiSection.value ? api('/admin/pki', { method: 'POST' }) : null,
            initialLoading.value && canManageSmtp.value ? api('/admin/system/config') : null
        ])
        if (overview) system.value = overview
        if (issuer) pki.value = issuer
        if (smtp) {
            config.value = { ...config.value, ...smtp, 'smtp.password': '' }
            syncSmtpForm(config.value)
        }
        initialLoading.value = false
    } catch (error: any) {
        if (disposed) return
        message.error(error?.message || String(error))
        if (initialLoading.value && error.status !== 401 && session.authenticated) {
            await router.replace({ path: '/service-unavailable', query: { next: route.fullPath } })
        }
    } finally {
        loading.value = false
    }
}

async function saveSmtp() {
    if (loading.value || savingSmtp.value || !await validateForm(smtpFormRef)) return
    savingSmtp.value = true
    try {
        const payload = {
            ...config.value,
            'smtp.host': smtpFormModel.host,
            'smtp.port': smtpFormModel.port,
            'smtp.username': smtpFormModel.username,
            'smtp.password': smtpFormModel.password,
            'smtp.from': smtpFormModel.from
        }
        if (!payload['smtp.password']) delete payload['smtp.password']
        if (!payload['smtp.enabled']) {
            if (!String(payload['smtp.host'] || '').trim()) delete payload['smtp.host']
            if (!String(payload['smtp.from'] || '').trim()) delete payload['smtp.from']
            if (payload['smtp.port'] === null || payload['smtp.port'] === undefined) {
                delete payload['smtp.port']
            }
        }
        const saved = await api<any>('/admin/system/config', { method: 'PUT', body: JSON.stringify(payload) })
        config.value = { ...config.value, ...saved, 'smtp.password': '' }
        syncSmtpForm(config.value)
        message.success(t('system.smtpSaved'))
    } catch (error: any) {
        message.error(error?.message || String(error))
    } finally {
        savingSmtp.value = false
    }
}

async function sendTest() {
    if (loading.value || sendingTestMail.value || !await validateForm(testMailFormRef)) return
    sendingTestMail.value = true
    try {
        await api('/admin/system/smtp/test', { method: 'POST', body: JSON.stringify(testMail.value) })
        message.success(t('system.testSent'))
    } catch (error: any) {
        message.error(error?.message || String(error))
    } finally {
        sendingTestMail.value = false
    }
}

async function reloadCa() {
    if (caMaintenanceBusy.value || loading.value) return
    caMaintenanceBusy.value = true
    try {
        const result = await api<any>('/admin/pki/reload', { method: 'POST' })
        await load()
        message.success(result.reload?.rotated ? t('system.customCaRotated') : t('system.customCaUnchanged'))
    } catch (error: any) {
        message.error(error?.message || String(error))
    } finally {
        caMaintenanceBusy.value = false
    }
}

async function resetSelfManagedCa() {
    if (caMaintenanceBusy.value || loading.value) return
    caMaintenanceBusy.value = true
    try {
        await api('/admin/pki/self-managed/reset', { method: 'POST' })
        await load()
        message.success(t('system.selfCaRotated'))
    } catch (error: any) {
        message.error(error?.message || String(error))
    } finally {
        caMaintenanceBusy.value = false
    }
}

function setSection(next: SystemSection) {
    section.value = next
    router.replace({ query: { ...route.query, section: next } })
}

watch(locale, (next, previous) => {
    const previousSubject = translateForLocale(previous, 'system.testSubjectDefault')
    const previousBody = translateForLocale(previous, 'system.testBodyDefault')
    if (testMail.value.subject === previousSubject) testMail.value.subject = translateForLocale(next, 'system.testSubjectDefault')
    if (testMail.value.body === previousBody) testMail.value.body = translateForLocale(next, 'system.testBodyDefault')
})

watch(
    () => route.query.section,
    (value) => {
        const next = String(value || '') as SystemSection
        if (availableSections.value.includes(next)) section.value = next
    }
)

watch(availableSections, (sections) => {
    if (!sections.includes(section.value)) section.value = sections[0] || 'overview'
})

watch(
    [issuerTagMeasurements, section],
    () => {
        if (section.value === 'pki') void measureIssuerTagWidths()
    },
    { flush: 'post' }
)

onMounted(load)
</script>

<template>
    <main class="page admin-layout">
        <aside ref="menuRef" class="admin-menu">
            <span class="menu-indicator" :style="menuIndicatorStyle" aria-hidden="true"></span>
            <div class="menu-title">{{ t('system.title') }}</div>
            <button v-if="canViewOverview" :class="{ active: section === 'overview' }" :aria-current="section === 'overview' ? 'page' : undefined" @click="setSection('overview')">
                <n-icon><PulseOutline /></n-icon><span>{{ t('system.overview') }}</span>
            </button>
            <button v-if="canManageSmtp" :class="{ active: section === 'smtp' }" :aria-current="section === 'smtp' ? 'page' : undefined" @click="setSection('smtp')">
                <n-icon><MailOutline /></n-icon><span>{{ t('system.smtp') }}</span>
            </button>
            <button v-if="canViewPkiSection" :class="{ active: section === 'pki' }" :aria-current="section === 'pki' ? 'page' : undefined" @click="setSection('pki')">
                <n-icon><ShieldCheckmarkOutline /></n-icon><span>PKI / CA</span>
            </button>
        </aside>

        <section class="admin-content" :aria-busy="loading">
            <PageLoadState v-if="initialLoading" />
            <template v-else>
            <section v-if="section === 'overview'" class="panel elevated runtime-panel">
                <div class="section-head">
                    <div>
                        <span class="section-kicker">{{ t('system.title') }}</span>
                        <h2>{{ t('system.overview') }}</h2>
                    </div>
                    <div class="section-actions">
                        <n-tag :type="systemStatusTagType(system.status)">{{ systemStatusLabel(system.status) }}</n-tag>
                        <n-button :loading="loading" @click="load">{{ t('common.refresh') }}</n-button>
                    </div>
                </div>
                <n-alert v-if="system.error" type="error" :show-icon="true">{{ system.error }}</n-alert>
                <article v-else class="runtime-summary">
                    <header class="runtime-summary-head">
                        <div class="runtime-summary-icon"><n-icon><PulseOutline /></n-icon></div>
                        <div class="runtime-summary-identity">
                            <span class="section-kicker">{{ t('system.runtimeService') }}</span>
                            <h3>NACT API</h3>
                            <p>{{ t('system.overviewDescription') }}</p>
                        </div>
                    </header>
                    <section class="runtime-info-section">
                        <h4>{{ t('system.serviceDetails') }}</h4>
                        <dl class="runtime-data-grid">
                            <div><dt>{{ t('system.systemStatus') }}</dt><dd>{{ systemStatusLabel(system.status) }}</dd></div>
                            <div><dt>{{ t('system.serverTime') }}</dt><dd>{{ formatTime(system.time) }}</dd></div>
                            <div><dt>{{ t('system.apiBasePath') }}</dt><dd><code>{{ system.api || '/api' }}</code></dd></div>
                        </dl>
                    </section>
                    <section class="runtime-info-section runtime-resource-section">
                        <h4>{{ t('system.resourceSnapshot') }}</h4>
                        <dl class="runtime-data-grid runtime-resource-grid">
                            <div><dt>{{ t('system.userCount') }}</dt><dd>{{ system.counts?.users ?? '-' }}</dd></div>
                            <div><dt>{{ t('system.activeTasks') }}</dt><dd>{{ system.counts?.active_tasks ?? '-' }}</dd></div>
                            <div><dt>{{ t('system.activeCertificates') }}</dt><dd>{{ system.counts?.active_certificates ?? '-' }}</dd></div>
                            <div><dt>{{ t('system.pendingMail') }}</dt><dd>{{ system.counts?.pending_mail ?? '-' }}</dd></div>
                        </dl>
                    </section>
                </article>
            </section>

            <section v-if="section === 'smtp'" class="panel elevated">
                <div class="section-head">
                    <div>
                        <span class="section-kicker">{{ t('system.title') }}</span>
                        <h2>{{ t('system.smtpTitle') }}</h2>
                    </div>
                    <n-tag :type="config['smtp.enabled'] ? 'success' : 'warning'">{{ config['smtp.enabled'] ? t('system.smtpEnabled') : t('system.smtpDisabled') }}</n-tag>
                </div>
                <n-form ref="smtpFormRef" :model="smtpFormModel" :rules="smtpRules" label-placement="top" @submit.prevent="saveSmtp">
                    <div class="smtp-form-grid">
                        <n-form-item class="smtp-span-2" :label="t('system.enableSmtp')"><n-switch v-model:value="config['smtp.enabled']" /></n-form-item>
                        <n-form-item path="host" :label="t('system.smtpHost')"><n-input v-model:value="smtpFormModel.host" :placeholder="t('placeholder.smtpHost')" /></n-form-item>
                        <n-form-item path="port" :label="t('system.smtpPort')"><n-input-number v-model:value="smtpFormModel.port" :min="1" :max="65535" :placeholder="t('placeholder.smtpPort')" /></n-form-item>
                        <n-form-item path="username" :label="t('system.smtpUsername')"><n-input v-model:value="smtpFormModel.username" :input-props="{ autocomplete: 'off' }" :placeholder="t('placeholder.smtpUsername')" /></n-form-item>
                        <n-form-item path="password" :label="t('system.smtpPassword')"
                            ><n-input
                                v-model:value="smtpFormModel.password"
                                type="password"
                                show-password-on="click"
                                :input-props="{ autocomplete: 'new-password' }"
                                :placeholder="config['smtp.password_set'] ? t('system.passwordSavedHint') : t('system.smtpPassword')"
                        /></n-form-item>
                        <n-form-item path="from" class="smtp-span-2" :label="t('system.sender')"><n-input v-model:value="smtpFormModel.from" :input-props="{ autocomplete: 'email' }" :placeholder="t('placeholder.smtpFrom')" /></n-form-item>
                        <div class="smtp-switch-grid smtp-span-2">
                            <label class="smtp-switch-option"><span>SMTP Auth</span><n-switch v-model:value="config['smtp.auth']" /></label>
                            <label class="smtp-switch-option"><span>SSL</span><n-switch v-model:value="config['smtp.ssl']" /></label>
                            <label class="smtp-switch-option"><span>STARTTLS</span><n-switch v-model:value="config['smtp.starttls']" /></label>
                        </div>
                    </div>
                    <div class="toolbar">
                        <n-button attr-type="submit" type="primary" :disabled="loading" :loading="savingSmtp">{{ t('system.saveSmtp') }}</n-button>
                    </div>
                </n-form>
                <n-divider />
                <h3>{{ t('system.testMail') }}</h3>
                <n-form ref="testMailFormRef" :model="testMail" :rules="testMailRules" label-placement="top" @submit.prevent="sendTest">
                    <div class="smtp-form-grid">
                        <n-form-item path="recipient" :label="t('system.recipient')"><n-input v-model:value="testMail.recipient" :input-props="{ autocomplete: 'email' }" :placeholder="t('placeholder.smtpRecipient')" /></n-form-item>
                        <n-form-item path="subject" :label="t('system.subject')"><n-input v-model:value="testMail.subject" :placeholder="t('system.subject')" /></n-form-item>
                        <n-form-item path="body" class="smtp-span-2" :label="t('system.body')"><n-input v-model:value="testMail.body" type="textarea" :placeholder="t('system.body')" /></n-form-item>
                    </div>
                    <div class="toolbar">
                        <n-button attr-type="submit" type="primary" :disabled="loading" :loading="sendingTestMail">{{ t('system.sendTest') }}</n-button>
                    </div>
                </n-form>
            </section>

            <section v-if="section === 'pki'" class="panel elevated pki-panel">
                <div class="section-head pki-page-head">
                    <div>
                        <span class="section-kicker">{{ t('system.title') }}</span>
                        <h2>PKI / CA</h2>
                    </div>
                    <n-tag v-if="pki.status" :type="pkiStatusTagType(pki.status.status)" size="large">
                        {{ pkiStatusLabel(pki.status.status) }}
                    </n-tag>
                </div>

                <n-alert v-if="pki.error" type="error" :show-icon="true">{{ pki.error }}</n-alert>
                <n-alert
                    v-if="pki.status && pki.status.can_issue === false"
                    class="pki-unavailable-alert"
                    type="error"
                    :title="t('system.caUnavailableDetailTitle')"
                    :show-icon="true"
                >
                    <p>{{ t('system.caUnavailableDetail') }}</p>
                    <ul v-if="pkiWarnings.length" class="pki-problem-list">
                        <li v-for="warning in pkiWarnings" :key="warning.code">{{ pkiWarningLabel(warning.code) }}</li>
                    </ul>
                </n-alert>
                <div v-else-if="pkiWarnings.length" class="pki-alerts">
                    <n-alert
                        v-for="warning in pkiWarnings"
                        :key="warning.code"
                        :type="warning.severity === 'error' ? 'error' : 'warning'"
                        :show-icon="true"
                    >
                        {{ pkiWarningLabel(warning.code) }}
                    </n-alert>
                </div>

                <article v-if="activeIssuer" class="pki-certificate-summary">
                    <header class="pki-certificate-head">
                        <div class="pki-certificate-icon"><n-icon><ShieldCheckmarkOutline /></n-icon></div>
                        <div class="pki-certificate-identity">
                            <span class="section-kicker">{{ t('system.activeCaCertificate') }}</span>
                            <h3>{{ issuerDisplayName(activeIssuer) }}</h3>
                            <p>{{ activeIssuer.subject_dn }}</p>
                        </div>
                        <div class="pki-certificate-tags">
                            <n-tag type="info">{{ caModeLabel(activeIssuer.mode) }}</n-tag>
                            <n-tag type="success">{{ issuerStatusLabel(activeIssuer.status) }}</n-tag>
                            <n-tag :type="issuerTrustTagType(activeIssuer)">{{ issuerTrustLabel(activeIssuer) }}</n-tag>
                            <n-tag :type="pki.status?.can_issue ? 'success' : 'error'">
                                {{ pki.status?.can_issue ? t('common.available') : t('common.unavailable') }}
                            </n-tag>
                        </div>
                    </header>

                    <section class="pki-info-section">
                        <h4>{{ t('system.certificateDetails') }}</h4>
                        <dl class="pki-data-grid">
                            <div>
                                <dt>{{ t('system.caModeField') }}</dt>
                                <dd>{{ caModeLabel(activeIssuer.mode) }}</dd>
                            </div>
                            <div>
                                <dt>{{ t('system.lifecycleStatus') }}</dt>
                                <dd>{{ issuerStatusLabel(activeIssuer.status) }}</dd>
                            </div>
                            <div>
                                <dt>{{ t('system.trustStatus') }}</dt>
                                <dd>{{ issuerTrustLabel(activeIssuer) }}</dd>
                            </div>
                            <div>
                                <dt>{{ t('system.validityPeriod') }}</dt>
                                <dd>{{ formatTime(activeIssuer.not_before) }} – {{ formatTime(activeIssuer.not_after) }}</dd>
                                <small>{{ t('system.daysRemaining', { count: activeIssuer.expires_in_days ?? 0 }) }}</small>
                            </div>
                            <div>
                                <dt>{{ t('system.activatedAt') }}</dt>
                                <dd>{{ formatTime(activeIssuer.activated_at) }}</dd>
                            </div>
                            <div>
                                <dt>{{ t('system.credentialCounts') }}</dt>
                                <dd>{{ t('system.credentialCountsValue', { total: activeIssuer.retained_credential_count ?? 0, active: activeIssuer.active_credential_count ?? 0 }) }}</dd>
                            </div>
                            <div>
                                <dt>{{ t('system.caSubject') }}</dt>
                                <dd>{{ activeIssuer.subject_dn || '-' }}</dd>
                            </div>
                            <div>
                                <dt>{{ t('system.certificateSigner') }}</dt>
                                <dd>{{ activeIssuer.certificate_issuer_dn || '-' }}</dd>
                            </div>
                            <div>
                                <dt>{{ t('system.chainRootSubject') }}</dt>
                                <dd>{{ activeIssuer.chain_root_subject_dn || '-' }}</dd>
                            </div>
                            <div>
                                <dt>{{ t('system.serialNumber') }}</dt>
                                <dd><code>{{ activeIssuer.serial_number || '-' }}</code></dd>
                            </div>
                            <div>
                                <dt>{{ t('system.certificateVersion') }}</dt>
                                <dd>{{ activeIssuer.certificate_version ? `X.509 v${activeIssuer.certificate_version}` : '-' }}</dd>
                            </div>
                            <div>
                                <dt>{{ t('system.issuerPublicKey') }}</dt>
                                <dd>{{ issuerKeyAlgorithmLabel(activeIssuer) }}</dd>
                                <small>{{ activeIssuer.key_size_bits ? t('common.bits', { count: activeIssuer.key_size_bits }) : t('system.unknownKeySize') }}</small>
                            </div>
                            <div>
                                <dt>{{ t('system.certificateSignature') }}</dt>
                                <dd>{{ activeIssuer.certificate_signature_algorithm || t('system.unknownCertificateAlgorithm') }}</dd>
                            </div>
                            <div>
                                <dt>{{ t('system.bundleSignature') }}</dt>
                                <dd>{{ activeIssuer.bundle_signature_algorithm || t('common.unknown') }}</dd>
                            </div>
                            <div>
                                <dt>{{ t('system.privateKeyProtection') }}</dt>
                                <dd>{{ privateKeyEncryptionLabel(activeIssuer) }}</dd>
                            </div>
                            <div class="pki-data-wide">
                                <dt>{{ t('system.fingerprint') }}</dt>
                                <dd><code>{{ activeIssuer.cert_fingerprint || '-' }}</code></dd>
                            </div>
                        </dl>
                    </section>

                </article>
                <n-empty v-else-if="!pki.error" :description="t('system.noActiveIssuer')" />

                <section class="pki-section pki-maintenance-section">
                    <div>
                        <h3>{{ t('system.caMaintenance') }}</h3>
                        <p>{{ maintenanceDescription }}</p>
                    </div>
                    <div class="pki-maintenance-actions">
                        <n-button v-if="canReloadCustomCa" type="warning" :loading="caMaintenanceBusy" :disabled="loading" @click="reloadCa">{{ t('system.reloadCustomCa') }}</n-button>
                        <n-popconfirm v-if="canResetSelfManaged" @positive-click="resetSelfManagedCa">
                            <template #trigger>
                                <n-button type="error" secondary :loading="caMaintenanceBusy" :disabled="loading">{{ t('system.rotateSelfCa') }}</n-button>
                            </template>
                            {{ t('system.rotateSelfCaWarning') }}
                        </n-popconfirm>
                    </div>
                </section>

                <section class="pki-section">
                    <div class="pki-section-heading">
                        <h3>{{ t('system.issuerHistory') }}</h3>
                        <p>{{ t('system.issuerHistoryDescription') }}</p>
                    </div>
                    <div
                        v-if="historicalIssuers.length"
                        ref="issuerTagMeasureRef"
                        class="issuer-tag-measurements"
                        aria-hidden="true"
                    >
                        <n-tag
                            v-for="item in issuerTagMeasurements"
                            :key="`${item.column}-${item.label}`"
                            :data-issuer-tag-column="item.column"
                            size="small"
                        >
                            {{ item.label }}
                        </n-tag>
                    </div>
                    <n-collapse
                        v-if="historicalIssuers.length"
                        class="issuer-history-collapse"
                        :style="issuerTagStyle"
                        accordion
                    >
                        <n-collapse-item v-for="issuer in historicalIssuers" :key="issuer.id" :name="issuer.id">
                            <template #header>
                                <div class="issuer-collapse-header">
                                    <div class="issuer-collapse-identity">
                                        <strong :title="issuerDisplayName(issuer)">{{ issuerDisplayName(issuer) }}</strong>
                                        <span class="issuer-collapse-serial" :title="issuer.serial_number || '-'">
                                            SN · {{ issuer.serial_number || '-' }}
                                        </span>
                                    </div>
                                    <div class="issuer-collapse-meta">
                                        <div class="issuer-collapse-tags">
                                            <n-tag size="small">{{ issuerStatusLabel(issuer.status) }}</n-tag>
                                            <n-tag size="small" :type="issuerTrustTagType(issuer)">{{ issuerTrustLabel(issuer) }}</n-tag>
                                            <n-tag size="small" type="info">{{ caModeLabel(issuer.mode) }}</n-tag>
                                        </div>
                                        <span class="issuer-header-expiry">{{ t('system.validUntilLabel') }} {{ formatTime(issuer.not_after) }}</span>
                                    </div>
                                </div>
                            </template>

                            <n-alert v-if="issuer.certificate_parse_error" type="warning" :show-icon="true">
                                {{ t('system.issuerCertificateParseError') }}
                            </n-alert>
                            <dl class="issuer-detail-grid">
                                <div><dt>{{ t('system.caSubject') }}</dt><dd>{{ issuer.subject_dn || '-' }}</dd></div>
                                <div><dt>{{ t('system.certificateSigner') }}</dt><dd>{{ issuer.certificate_issuer_dn || '-' }}</dd></div>
                                <div><dt>{{ t('system.chainRootSubject') }}</dt><dd>{{ issuer.chain_root_subject_dn || '-' }}</dd></div>
                                <div><dt>{{ t('system.validityPeriod') }}</dt><dd>{{ formatTime(issuer.not_before) }} – {{ formatTime(issuer.not_after) }}</dd></div>
                                <div><dt>{{ t('system.serialNumber') }}</dt><dd><code>{{ issuer.serial_number || '-' }}</code></dd></div>
                                <div><dt>{{ t('system.issuerKeyId') }}</dt><dd><code>{{ issuer.issuer_key_id || '-' }}</code></dd></div>
                                <div>
                                    <dt>{{ t('system.issuerPublicKey') }}</dt>
                                    <dd>{{ issuerKeyAlgorithmLabel(issuer) }}<span v-if="issuer.key_size_bits"> · {{ t('common.bits', { count: issuer.key_size_bits }) }}</span></dd>
                                </div>
                                <div><dt>{{ t('system.certificateSignature') }}</dt><dd>{{ issuer.certificate_signature_algorithm || '-' }}</dd></div>
                                <div><dt>{{ t('system.chainCertificateCount') }}</dt><dd>{{ issuer.chain_certificate_count ?? '-' }}</dd></div>
                                <div><dt>{{ t('system.activatedAt') }}</dt><dd>{{ formatTime(issuer.activated_at) }}</dd></div>
                                <div><dt>{{ t('system.deactivatedAt') }}</dt><dd>{{ formatTime(issuer.deactivated_at) }}</dd></div>
                                <div><dt>{{ t('system.credentialCounts') }}</dt><dd>{{ t('system.credentialCountsValue', { total: issuer.retained_credential_count ?? 0, active: issuer.active_credential_count ?? 0 }) }}</dd></div>
                                <div class="issuer-detail-wide"><dt>{{ t('system.fingerprint') }}</dt><dd><code>{{ issuer.cert_fingerprint }}</code></dd></div>
                                <template v-if="!issuer.trusted">
                                    <div><dt>{{ t('system.markedUntrustedAt') }}</dt><dd>{{ formatTime(issuer.untrusted_at) }}</dd></div>
                                    <div><dt>{{ t('system.markedUntrustedBy') }}</dt><dd>{{ issuer.untrusted_by_username || '-' }}</dd></div>
                                </template>
                            </dl>
                            <div v-if="canManageIssuerTrust" class="issuer-trust-actions">
                                <n-button
                                    v-if="issuer.trusted"
                                    type="error"
                                    secondary
                                    @click="openIssuerTrustDialog(issuer, 'untrust')"
                                >
                                    {{ t('system.markIssuerUntrusted') }}
                                </n-button>
                                <n-button
                                    v-else
                                    type="warning"
                                    secondary
                                    @click="openIssuerTrustDialog(issuer, 'restore')"
                                >
                                    {{ t('system.restoreIssuerTrust') }}
                                </n-button>
                            </div>
                        </n-collapse-item>
                    </n-collapse>
                    <n-empty v-else :description="t('system.noIssuerHistory')" />
                </section>
            </section>
            </template>
        </section>

        <n-modal v-model:show="trustDialogOpen" :mask-closable="!trustSaving" :close-on-esc="!trustSaving">
            <div class="dialog-card dialog-compact" role="dialog" aria-modal="true" :aria-label="trustDialogAction === 'untrust' ? t('system.markIssuerUntrusted') : t('system.restoreIssuerTrust')">
                <div class="dialog-head">
                    <div>
                        <span class="section-kicker">PKI / CA</span>
                        <h2>{{ trustDialogAction === 'untrust' ? t('system.markIssuerUntrusted') : t('system.restoreIssuerTrust') }}</h2>
                    </div>
                    <button class="icon-button" type="button" :disabled="trustSaving" :aria-label="t('common.close')" :title="t('common.close')" @click="trustDialogOpen = false">
                        <n-icon><CloseOutline /></n-icon>
                    </button>
                </div>
                <p class="dialog-description"><strong>{{ issuerDisplayName(trustDialogTarget) }}</strong></p>
                <n-alert :type="trustDialogAction === 'untrust' ? 'error' : 'warning'" :show-icon="true">
                    {{ trustDialogAction === 'untrust' ? t('system.markIssuerUntrustedWarning') : t('system.restoreIssuerTrustWarning') }}
                </n-alert>
                <div class="dialog-actions">
                    <n-button :disabled="trustSaving" @click="trustDialogOpen = false">{{ t('common.cancel') }}</n-button>
                    <n-button
                        :type="trustDialogAction === 'untrust' ? 'error' : 'warning'"
                        :loading="trustSaving"
                        @click="confirmIssuerTrust"
                    >
                        {{ trustDialogAction === 'untrust' ? t('system.confirmMarkUntrusted') : t('system.confirmRestoreTrust') }}
                    </n-button>
                </div>
            </div>
        </n-modal>
    </main>
</template>
