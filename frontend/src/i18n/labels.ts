import { activeLocaleConfig, t } from './index'
import type { LabelGroup } from './locales/types'

function label(group: LabelGroup, key: string) {
    const catalog = activeLocaleConfig.value.labels[group] as Record<string, string>
    return catalog[key] || catalog._fallback
}

export function permissionLabel(code: string) {
    return label('permission', code)
}

export function taskStatusLabel(status: string) {
    return label('taskStatus', status)
}

export function taskEventLabel(event: string) {
    return label('taskEvent', event)
}

export function userStatusLabel(status: string) {
    return label('userStatus', status)
}

export function certificateStatusLabel(status: string) {
    return label('certificateStatus', status)
}

export function issuerStatusLabel(status: string) {
    return label('issuerStatus', status)
}

export function caModeLabel(mode: string) {
    return label('caMode', mode)
}

export function pkiWarningLabel(code: string) {
    return label('pkiWarning', code)
}

export function passkeyStatusLabel(status: string) {
    return label('passkeyStatus', status)
}

export function passkeyTransportLabel(transport: string) {
    return label('passkeyTransport', transport)
}

export function passkeyBackupLabel(status: string) {
    return label('passkeyBackup', status)
}

export function auditActionLabel(action: string) {
    return label('auditAction', action)
}

export function auditTargetLabel(target: string) {
    return label('auditTarget', target)
}

export function taskEventSummary(event: any) {
    if (event?.event_type === 'INIT' && event?.cert_id == null) return t('event.taskCreated')
    if (event?.event_type === 'STATUS_CHECKED') return t('event.agentCheckedStatus')
    if (event?.event_type === 'CREDENTIAL_ROTATED') return t('event.credentialsRotated')
    if (event?.event_type === 'CREDENTIAL_CONVERGED') return t('event.credentialConverged')
    if (event?.event_type === 'CREDENTIALS_REISSUED_BY_OWNER') return t('event.credentialsReset')
    if (event?.event_type === 'CONFIRMED_DONE') return t('event.completionConfirmed')
    if (event?.event_type === 'CANCELLED') return t('event.taskCancelled')
    if (event?.event_type === 'ACCEPTANCE_REJECTED') return t('event.acceptanceRejected')
    return String(event?.summary || '').trim() || t('task.noEventSummary')
}

export function taskEventDetail(event: any) {
    if (event?.event_type === 'INIT' && event?.cert_id == null) return t('event.waitingForAgent')
    if (event?.event_type === 'CONFIRMED_DONE') return t('event.credentialsRevokedImmediately')
    if (event?.event_type === 'CANCELLED') return t('event.credentialsRevoked')
    if (event?.event_type === 'CREDENTIAL_CONVERGED') return t('event.credentialConvergedDetail')
    if (event?.event_type === 'CREDENTIALS_REISSUED_BY_OWNER') return t('event.credentialsResetDetail')
    return String(event?.detail || '').trim()
}

export function taskStatusTagType(status: string) {
    if (status === 'FAILED') return 'error'
    if (status === 'NEED_USER_ACTION' || status === 'BLOCKED') return 'warning'
    if (status === 'PENDING_CONFIRMATION' || status === 'RUNNING') return 'info'
    if (status === 'CONFIRMED_DONE') return 'success'
    return 'default'
}
