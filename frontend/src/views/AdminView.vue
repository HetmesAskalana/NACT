<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useMessage, type FormInst, type FormRules } from 'naive-ui'
import { useRoute, useRouter } from 'vue-router'
import {
    AddOutline,
    ArrowBackOutline,
    ClipboardOutline,
    CloseOutline,
    DocumentTextOutline,
    KeyOutline,
    PeopleOutline,
    RefreshOutline,
    SearchOutline,
    ShieldCheckmarkOutline
} from '@vicons/ionicons5'
import { api } from '../api/http'
import AccountValidationInput from '../components/AccountValidationInput.vue'
import PasswordRequirementsInput from '../components/PasswordRequirementsInput.vue'
import PageLoadState from '../components/PageLoadState.vue'
import { useSlidingIndicator } from '../composables/useSlidingIndicator'
import { formatDateTime, useI18n } from '../i18n'
import { PERMISSIONS, useSession } from '../stores/session'
import {
    auditActionLabel,
    auditTargetLabel,
    certificateStatusLabel,
    permissionLabel,
    taskEventDetail,
    taskEventSummary,
    taskEventLabel,
    taskStatusLabel,
    userStatusLabel
} from '../i18n/labels'
import {
    accountRules,
    limits,
    matchingRule,
    predicateRule,
    requiredRule,
    validateForm,
    validOptionalText,
    validRoleCode
} from '../validation'

const message = useMessage()
const session = useSession()
const route = useRoute()
const router = useRouter()
const { t } = useI18n()
type AdminSection = 'users' | 'roles' | 'tasks' | 'certs' | 'audit'
const validSections = new Set<AdminSection>(['users', 'roles', 'tasks', 'certs', 'audit'])
const requestedSection = String(route.query.section || '') as AdminSection
const section = ref<AdminSection>(validSections.has(requestedSection) ? requestedSection : 'users')
const { containerRef: menuRef, indicatorStyle: menuIndicatorStyle } = useSlidingIndicator(section, 'button.active')
const users = ref<any[]>([])
const roles = ref<any[]>([])
const permissions = ref<any[]>([])
const tasks = ref<any[]>([])
const certs = ref<any[]>([])
const audit = ref<any[]>([])
const auditCategory = ref<string | null>(null)
const auditHasMore = ref(false)
const auditLoadingMore = ref(false)
const auditLoading = ref(false)
const auditError = ref('')
let auditRequest = 0
const AUDIT_PAGE_SIZE = 50
const selectedUser = ref<any | null>(null)
const selectedTask = ref<any | null>(null)
const taskPanel = ref<HTMLElement | null>(null)
let taskSelectRequest = 0
const selectedRole = ref<any | null>(null)
const newUser = ref<any>({ username: '', email: '', password: '', confirm_password: '', display_name: '' })
const newRole = ref<any>({ code: '', name: '', description: '', permission_mask: '0' })
const passwordForm = ref({ password: '', confirm_password: '' })
const createUserFormRef = ref<FormInst | null>(null)
const selectedUserFormRef = ref<FormInst | null>(null)
const passwordFormRef = ref<FormInst | null>(null)
const createRoleFormRef = ref<FormInst | null>(null)
const selectedRoleFormRef = ref<FormInst | null>(null)
const createUserValidationAttempted = ref(false)
const selectedUserValidationAttempted = ref(false)
const passwordValidationAttempted = ref(false)
const userRoles = ref<number[]>([])
const directPermissionCodes = ref<string[]>([])
const newRolePermissionCodes = ref<string[]>([])
const selectedRolePermissionCodes = ref<string[]>([])
const loading = ref(false)
const initialLoading = ref(true)
let disposed = false
onBeforeUnmount(() => { disposed = true })
const refreshing = ref(false)
const savingAction = ref('')
const certificatesLoading = ref(false)
const createUserModal = ref(false)
const createRoleModal = ref(false)
const userSearch = ref('')
const taskScope = ref<'active' | 'all'>('active')
const taskSearch = ref('')
const taskOwnerFilter = ref<number | null>(null)
const taskStatusFilter = ref<string | null>(null)
const terminalTaskStatuses = new Set(['CONFIRMED_DONE', 'CANCELLED', 'EXPIRED'])
const taskStatusValues = ['CREATED', 'RUNNING', 'NEED_USER_ACTION', 'BLOCKED', 'PENDING_CONFIRMATION', 'FAILED', 'CONFIRMED_DONE', 'CANCELLED', 'EXPIRED']

const canManagePermissions = computed(() => session.isSuper)
const canViewRoles = computed(() => session.hasPermission(PERMISSIONS.PERM_ROLE_VIEW))
const canViewUsers = computed(() => session.hasPermission(PERMISSIONS.PERM_USER_VIEW))
const canUpdateUsers = computed(() => session.hasPermission(PERMISSIONS.PERM_USER_UPDATE_BASIC))
const canDisableUsers = computed(() => session.hasPermission(PERMISSIONS.PERM_USER_DISABLE))
const canViewActiveTasks = computed(() => session.hasPermission(PERMISSIONS.PERM_TASK_VIEW_ALL_ACTIVE))
const canViewAllTasks = computed(() => session.hasPermission(PERMISSIONS.PERM_TASK_VIEW_ALL))
const canViewTasks = computed(() => canViewActiveTasks.value || canViewAllTasks.value)
const canCancelTasks = computed(() => session.hasPermission(PERMISSIONS.PERM_TASK_ADMIN_CANCEL))
const canViewCertificates = computed(() => session.hasPermission(PERMISSIONS.PERM_CERT_VIEW_STATUS))
const canViewAudit = computed(() => session.hasPermission(PERMISSIONS.PERM_AUDIT_VIEW))
const certificateEmptyDescription = computed(() =>
    loading.value || certificatesLoading.value
        ? t('admin.certificatesLoading')
        : t('admin.noActiveCertificates')
)
const availableSections = computed<AdminSection[]>(() => [
    canViewUsers.value ? 'users' : null,
    canViewRoles.value ? 'roles' : null,
    canViewTasks.value ? 'tasks' : null,
    canViewCertificates.value ? 'certs' : null,
    canViewAudit.value ? 'audit' : null
].filter((value): value is AdminSection => value !== null))
const selectedUserIsSuper = computed(() => String(selectedUser.value?.self_permission_mask) === '-1')
const roleOptions = computed(() => roles.value.map((r) => ({ label: `${roleName(r)} (${r.code})`, value: Number(r.id) })))
const activeTasks = computed(() => tasks.value.filter((t) => !terminalTaskStatuses.has(t.status)))
const taskOwnerOptions = computed(() => {
    const owners = new Map<number, { uid: number, username: string }>()
    for (const task of tasks.value) {
        const uid = Number(task.user_id)
        owners.set(uid, { uid, username: String(task.owner_username || uid) })
    }
    return [...owners.values()]
        .sort((left, right) => left.username.localeCompare(right.username) || left.uid - right.uid)
        .map((owner) => ({
            label: `${owner.username} · UID: ${owner.uid}`,
            value: owner.uid,
            username: owner.username,
            uid: owner.uid
        }))
})
const taskStatusOptions = computed(() => taskStatusValues
    .filter((status) => taskScope.value === 'all' || !terminalTaskStatuses.has(status))
    .map((value) => ({ label: taskStatusLabel(value), value })))
const taskFiltersActive = computed(() => Boolean(taskSearch.value.trim() || taskOwnerFilter.value || taskStatusFilter.value))
const visibleTasks = computed(() => {
    const query = taskSearch.value.trim().toLocaleLowerCase()
    return (taskScope.value === 'active' ? activeTasks.value : tasks.value).filter((task) => {
        if (taskOwnerFilter.value && Number(task.user_id) !== taskOwnerFilter.value) return false
        if (taskStatusFilter.value && task.status !== taskStatusFilter.value) return false
        if (!query) return true
        return [task.title, task.summary].some((value) => String(value || '').toLocaleLowerCase().includes(query))
    })
})
const filteredUsers = computed(() => {
    const query = userSearch.value.trim().toLowerCase()
    if (!query) return users.value
    return users.value.filter((user) => [user.username, user.display_name, user.email, user.roles].some((value) => String(value || '').toLowerCase().includes(query)))
})
const permissionByCode = computed(() => Object.fromEntries(permissions.value.map((p) => [p.code, p])))
const assignablePermissions = computed(() => permissions.value.filter((p) => p.assignable !== false))
const canCancelSelectedTask = computed(
    () => canCancelTasks.value && selectedTask.value && !terminalTaskStatuses.has(selectedTask.value.status)
)
const userStatusOptions = computed(() => ['ACTIVE', 'DISABLED', 'LOCKED', 'PENDING'].map((value) => ({ label: userStatusLabel(value), value })))
const createUserRules = computed<FormRules>(() => ({
    username: accountRules(t).username,
    email: accountRules(t).email,
    display_name: accountRules(t).displayName,
    password: accountRules(t).password
}))
const selectedUserRules = computed<FormRules>(() => ({
    email: accountRules(t).email,
    display_name: accountRules(t).displayName
}))
const passwordConfirmationRules = computed<FormRules>(() => ({
    password: accountRules(t).password,
    confirm_password: [
        requiredRule(t('validation.confirmationRequired')),
        matchingRule(() => passwordForm.value.password, t('validation.passwordMismatch'))
    ]
}))
const createUserRulesWithConfirmation = computed<FormRules>(() => ({
    ...createUserRules.value,
    confirm_password: [
        requiredRule(t('validation.confirmationRequired')),
        matchingRule(() => newUser.value.password, t('validation.passwordMismatch'))
    ]
}))
const roleRules = computed<FormRules>(() => ({
    code: [
        requiredRule(t('validation.roleCodeRequired')),
        predicateRule(validRoleCode, t('validation.roleCodeInvalid'))
    ],
    name: [
        requiredRule(t('validation.roleNameRequired')),
        predicateRule(
            (value) => String(value || '').trim().length > 0
                && validOptionalText(value, limits.roleName, false),
            t('validation.roleNameInvalid')
        )
    ],
    description: [predicateRule(
        (value) => validOptionalText(value, limits.roleDescription, false),
        t('validation.roleDescriptionInvalid')
    )]
}))
function syncSectionQuery() {
    if (String(route.query.section || '') === section.value) return
    router.replace({ path: '/admin', query: { ...route.query, section: section.value } }).catch(() => undefined)
}

function setSection(next: AdminSection) {
    section.value = next
    syncSectionQuery()
}

function maskFromCodes(codes: string[]) {
    return codes.reduce((mask, code) => mask | BigInt(permissionByCode.value[code]?.mask || '0'), 0n).toString()
}

function taskLabel(task: any) {
    return task?.title || t('task.untitled', { suffix: String(task?.task_key || '').slice(-6) })
}

function roleName(role: any) {
    if (role?.code === 'USER') return t('role.userName')
    if (role?.code === 'ADMIN') return t('role.adminName')
    return role?.name || role?.code || t('role.unnamed')
}

function roleDescription(role: any) {
    if (role?.code === 'USER') return t('role.userDescription')
    if (role?.code === 'ADMIN') return t('role.adminDescription')
    return role?.description || ''
}

function userRoleNames(value: unknown) {
    const codes = String(value || '').split(',').map((code) => code.trim()).filter(Boolean)
    if (!codes.length) return t('admin.noRole')
    return codes.map((code) => roleName(roles.value.find((role) => role.code === code) || { code, name: code })).join(', ')
}

function taskSummary(task: any) {
    return String(task?.summary || '').trim() || t('task.noSummary')
}

function formatTime(value: string | null | undefined) {
    return formatDateTime(value)
}

function auditActor(entry: any) {
    if (entry?.actor_username) return entry.actor_username
    if (entry?.actor_user_id != null) return `UID ${entry.actor_user_id}`
    return t('admin.systemActor')
}

function auditTarget(entry: any) {
    const label = auditTargetLabel(entry?.target_type)
    return entry?.target_type === 'WEBAUTHN_CREDENTIAL' || entry?.target_id == null
        ? label
        : `${label} ${entry.target_id}`
}

function sortedEvents(task: any) {
    return [...(task?.events || [])].sort((a, b) => Number(b.id || 0) - Number(a.id || 0))
}

function clearTaskFilters() {
    taskSearch.value = ''
    taskOwnerFilter.value = null
    taskStatusFilter.value = null
}

function filterTaskOwner(pattern: string, option: any) {
    const query = pattern.trim().toLocaleLowerCase()
    if (!query) return true
    const username = String(option.username || '').toLocaleLowerCase()
    const uid = String(option.uid ?? '')
    return username.includes(query) || uid.includes(query)
}

function userStatusTagType(status: string) {
    if (status === 'ACTIVE') return 'success'
    if (status === 'DISABLED' || status === 'LOCKED') return 'error'
    return 'warning'
}

function certificateTagType(status: string) {
    if (status === 'ACTIVE') return 'success'
    if (status === 'REVOKED' || status === 'EXPIRED') return 'error'
    if (status === 'SUPERSEDED' || status === 'EXPIRED_SUPERSEDED') return 'warning'
    return 'default'
}

async function loadBase() {
    await session.load().catch(() => undefined)
    if (!canViewRoles.value) {
        roles.value = []
        permissions.value = []
        return
    }
    roles.value = await api<any[]>('/admin/roles')
    permissions.value = await api<any[]>('/admin/permissions')
    const nextRole = roles.value.find((role) => role.id === selectedRole.value?.id) || roles.value[0]
    if (nextRole) selectRole(nextRole)
    else selectedRole.value = null
}

async function loadUsers() {
    if (!canViewUsers.value) {
        users.value = []
        selectedUser.value = null
        return
    }
    users.value = await api<any[]>('/admin/users')
    const nextUser = users.value.find((user) => user.id === selectedUser.value?.id) || users.value[0]
    if (nextUser) await selectUser(Number(nextUser.id))
    else selectedUser.value = null
}

async function loadTasks() {
    if (!canViewTasks.value) {
        tasks.value = []
        selectedTask.value = null
        return
    }
    const activeOnly = !canViewAllTasks.value
    if (activeOnly) taskScope.value = 'active'
    tasks.value = await api<any[]>(`/admin/tasks?active=${activeOnly}`)
    if (selectedTask.value) await selectTask(selectedTask.value.id)
}

async function loadCerts() {
    if (!canViewCertificates.value) {
        certs.value = []
        return
    }
    certificatesLoading.value = true
    try {
        certs.value = await api<any[]>('/admin/certificates')
    } finally {
        certificatesLoading.value = false
    }
}

function auditQuery(before?: number) {
    const params = new URLSearchParams()
    params.set('limit', String(AUDIT_PAGE_SIZE))
    if (auditCategory.value) params.set('category', auditCategory.value)
    if (before) params.set('before', String(before))
    return `/admin/audit?${params.toString()}`
}

async function loadAudit() {
    const request = ++auditRequest
    if (!canViewAudit.value) {
        audit.value = []
        auditHasMore.value = false
        return
    }
    auditLoading.value = true
    auditError.value = ''
    try {
        const rows = await api<any[]>(auditQuery())
        if (request !== auditRequest) return
        audit.value = rows
        auditHasMore.value = rows.length === AUDIT_PAGE_SIZE
    } catch (error: any) {
        if (request !== auditRequest) return
        auditError.value = error?.message || String(error)
        throw error
    } finally {
        if (request === auditRequest) auditLoading.value = false
    }
}

async function loadMoreAudit() {
    if (auditLoadingMore.value || auditLoading.value || !audit.value.length) return
    const request = auditRequest
    auditLoadingMore.value = true
    try {
        const before = Number(audit.value[audit.value.length - 1]?.id)
        const rows = await api<any[]>(auditQuery(before))
        if (request !== auditRequest) return
        audit.value = [...audit.value, ...rows]
        auditHasMore.value = rows.length === AUDIT_PAGE_SIZE
    } catch (error: any) {
        message.error(error?.message || String(error))
    } finally {
        auditLoadingMore.value = false
    }
}

function setAuditCategory(next: string | null) {
    if (auditCategory.value === next) return
    auditCategory.value = next
    loadAudit().catch((error: any) => message.error(error?.message || String(error)))
}

function auditCategoryLabel(category: string) {
    if (category === 'SECURITY') return t('admin.auditCategorySecurity')
    if (category === 'ADMIN') return t('admin.auditCategoryAdmin')
    if (category === 'ACTIVITY') return t('admin.auditCategoryActivity')
    return category
}

function auditCategoryTagType(category: string) {
    if (category === 'SECURITY') return 'error'
    if (category === 'ADMIN') return 'warning'
    return 'default'
}

async function loadAll() {
    if (loading.value) return
    loading.value = true
    try {
        await loadBase()
        if (!availableSections.value.includes(section.value)) {
            section.value = availableSections.value[0] || 'users'
        }
        syncSectionQuery()
        await Promise.all([loadUsers(), loadTasks(), loadCerts(), loadAudit()])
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

async function refresh(action: () => Promise<void>) {
    if (refreshing.value) return
    refreshing.value = true
    try {
        await action()
    } catch (error: any) {
        message.error(error?.message || String(error))
    } finally {
        refreshing.value = false
    }
}

let userSelectRequest = 0

async function selectUser(id: number) {
    const request = ++userSelectRequest
    const detail: any = await api(`/admin/users/${id}`)
    if (request !== userSelectRequest) return
    selectedUser.value = detail
    userRoles.value = selectedUser.value.roles.map((r: any) => Number(r.id))
    directPermissionCodes.value = selectedUser.value.self_permission_codes || []
    passwordForm.value = { password: '', confirm_password: '' }
    selectedUserValidationAttempted.value = false
    passwordValidationAttempted.value = false
}

async function selectTask(id: number) {
    const request = ++taskSelectRequest
    try {
        const detail = await api(`/admin/tasks/${id}`)
        if (request !== taskSelectRequest) return
        selectedTask.value = detail
        await nextTick()
        if (window.matchMedia('(max-width: 860px)').matches) {
            taskPanel.value?.closest('.admin-content')?.scrollTo({ top: 0 })
        }
    } catch (error: any) {
        if (request === taskSelectRequest) message.error(error?.message || String(error))
    }
}

function backToTaskList() {
    taskSelectRequest++
    selectedTask.value = null
}

watch(taskScope, () => {
    if (taskStatusFilter.value && !taskStatusOptions.value.some((option) => option.value === taskStatusFilter.value)) {
        taskStatusFilter.value = null
    }
})

watch(
    () => route.query.section,
    (value) => {
        const next = String(value || '') as AdminSection
        if (validSections.has(next) && availableSections.value.includes(next)) section.value = next
    }
)

function selectRole(role: any) {
    selectedRole.value = { ...role, permission_mask: String(role.permission_mask) }
    selectedRolePermissionCodes.value = role.permission_codes || []
}

async function createUser() {
    if (savingAction.value) return
    createUserValidationAttempted.value = true
    if (!await validateForm(createUserFormRef)) return
    savingAction.value = 'create-user'
    try {
        const { confirm_password: _confirmation, ...payload } = newUser.value
        const created = await api<any>('/admin/users', { method: 'POST', body: JSON.stringify(payload) })
        newUser.value = { username: '', email: '', password: '', confirm_password: '', display_name: '' }
        await loadUsers()
        if (created?.id) await selectUser(Number(created.id))
        createUserModal.value = false
        message.success(t('admin.userCreated'))
    } catch (error: any) {
        message.error(error.message)
    } finally {
        savingAction.value = ''
    }
}

function openCreateUser() {
    newUser.value = { username: '', email: '', password: '', confirm_password: '', display_name: '' }
    createUserValidationAttempted.value = false
    createUserModal.value = true
}

async function saveUserBasic() {
    if (!selectedUser.value || !canUpdateUsers.value || savingAction.value) return
    const targetId = selectedUser.value.id
    const payload: Record<string, unknown> = {
        email: selectedUser.value.email,
        email_verified: selectedUser.value.email_verified,
        display_name: selectedUser.value.display_name
    }
    if (canDisableUsers.value) payload.status = selectedUser.value.status
    selectedUserValidationAttempted.value = true
    savingAction.value = 'user-basic'
    try {
        if (!await validateForm(selectedUserFormRef) || selectedUser.value?.id !== targetId) return
        await api(`/admin/users/${targetId}`, { method: 'PUT', body: JSON.stringify(payload) })
        await loadUsers()
        message.success(t('admin.userSaved'))
    } catch (error: any) {
        message.error(error?.message || String(error))
    } finally {
        savingAction.value = ''
    }
}

async function resetPassword() {
    if (!selectedUser.value || savingAction.value) return
    const targetId = selectedUser.value.id
    const password = passwordForm.value.password
    passwordValidationAttempted.value = true
    savingAction.value = 'reset-password'
    try {
        if (!await validateForm(passwordFormRef) || selectedUser.value?.id !== targetId) return
        await api(`/admin/users/${targetId}/password`, {
            method: 'POST',
            body: JSON.stringify({ password })
        })
        if (selectedUser.value?.id === targetId) passwordForm.value = { password: '', confirm_password: '' }
        message.success(t('admin.passwordReset'))
    } catch (error: any) {
        message.error(error?.message || String(error))
    } finally {
        savingAction.value = ''
    }
}

async function saveRoles() {
    if (!selectedUser.value || !canManagePermissions.value) return
    try {
        await api(`/admin/users/${selectedUser.value.id}/roles`, { method: 'PUT', body: JSON.stringify({ role_ids: userRoles.value }) })
        await selectUser(selectedUser.value.id)
        await loadUsers()
        message.success(t('admin.rolesUpdated'))
    } catch (error: any) {
        message.error(error?.message || String(error))
    }
}

async function saveDirectMask() {
    if (!selectedUser.value || !canManagePermissions.value || selectedUserIsSuper.value) return
    try {
        const self_permission_mask = maskFromCodes(directPermissionCodes.value)
        await api(`/admin/users/${selectedUser.value.id}/permissions`, { method: 'PUT', body: JSON.stringify({ self_permission_mask }) })
        await selectUser(selectedUser.value.id)
        await loadUsers()
        message.success(t('admin.directPermissionsUpdated'))
    } catch (error: any) {
        message.error(error?.message || String(error))
    }
}

async function createRole() {
    if (!canManagePermissions.value || savingAction.value || !await validateForm(createRoleFormRef)) return
    savingAction.value = 'create-role'
    try {
        await api('/admin/roles', { method: 'POST', body: JSON.stringify({ ...newRole.value, permission_mask: maskFromCodes(newRolePermissionCodes.value) }) })
        newRole.value = { code: '', name: '', description: '', permission_mask: '0' }
        newRolePermissionCodes.value = []
        await loadBase()
        createRoleModal.value = false
        message.success(t('admin.roleCreated'))
    } catch (error: any) {
        message.error(error.message)
    } finally {
        savingAction.value = ''
    }
}

function openCreateRole() {
    newRole.value = { code: '', name: '', description: '', permission_mask: '0' }
    newRolePermissionCodes.value = []
    createRoleModal.value = true
}

async function saveRole() {
    if (!selectedRole.value || !canManagePermissions.value || savingAction.value || !await validateForm(selectedRoleFormRef)) return
    savingAction.value = 'save-role'
    try {
        const payload: Record<string, unknown> = {
            name: selectedRole.value.name, description: selectedRole.value.description
        }
        if (!selectedRole.value.system_role) {
            payload.enabled = selectedRole.value.enabled
            payload.permission_mask = maskFromCodes(selectedRolePermissionCodes.value)
        }
        await api(`/admin/roles/${selectedRole.value.id}`, {
            method: 'PUT',
            body: JSON.stringify(payload)
        })
        await loadBase()
        message.success(t('admin.roleSaved'))
    } catch (error: any) {
        message.error(error?.message || String(error))
    } finally {
        savingAction.value = ''
    }
}

async function deleteRole() {
    if (!selectedRole.value || !canManagePermissions.value) return
    try {
        await api(`/admin/roles/${selectedRole.value.id}`, { method: 'DELETE' })
        selectedRole.value = null
        selectedRolePermissionCodes.value = []
        await loadAll()
        message.success(t('admin.roleDeleted'))
    } catch (error: any) {
        message.error(error?.message || String(error))
    }
}

async function openTaskFromCert(cert: any) {
    setSection('tasks')
    await loadTasks()
    await selectTask(Number(cert.task_id))
}

async function cancelSelectedTask() {
    if (!selectedTask.value) return
    try {
        await api(`/tasks/${selectedTask.value.id}/cancel`, { method: 'POST' })
        await loadTasks()
        message.success(t('admin.taskCancelled'))
    } catch (error: any) {
        message.error(error?.message || String(error))
    }
}

onMounted(loadAll)
</script>

<template>
    <main class="page admin-layout">
        <aside ref="menuRef" class="admin-menu">
            <span class="menu-indicator" :style="menuIndicatorStyle" aria-hidden="true"></span>
            <div class="menu-title">{{ t('admin.title') }}</div>
            <button v-if="canViewUsers" :class="{ active: section === 'users' }" :aria-current="section === 'users' ? 'page' : undefined" @click="setSection('users')">
                <n-icon><PeopleOutline /></n-icon><span>{{ t('admin.users') }}</span>
            </button>
            <button v-if="canViewRoles" :class="{ active: section === 'roles' }" :aria-current="section === 'roles' ? 'page' : undefined" @click="setSection('roles')">
                <n-icon><KeyOutline /></n-icon><span>{{ t('admin.roles') }}</span>
            </button>
            <button v-if="canViewTasks" :class="{ active: section === 'tasks' }" :aria-current="section === 'tasks' ? 'page' : undefined" @click="setSection('tasks')">
                <n-icon><ClipboardOutline /></n-icon><span>{{ t('admin.tasks') }}</span>
            </button>
            <button v-if="canViewCertificates" :class="{ active: section === 'certs' }" :aria-current="section === 'certs' ? 'page' : undefined" @click="setSection('certs')">
                <n-icon><ShieldCheckmarkOutline /></n-icon><span>{{ t('admin.certificates') }}</span>
            </button>
            <button v-if="canViewAudit" :class="{ active: section === 'audit' }" :aria-current="section === 'audit' ? 'page' : undefined" @click="setSection('audit')">
                <n-icon><DocumentTextOutline /></n-icon><span>{{ t('admin.audit') }}</span>
            </button>
        </aside>

        <section
            class="admin-content"
            :class="{ 'admin-content-workspace': section === 'users' || section === 'roles' }"
            :aria-busy="loading"
        >
            <PageLoadState v-if="initialLoading" />
            <template v-else>
            <div v-if="section === 'users'" class="admin-stack admin-workspace-stack">
                <section class="admin-workspace">
                    <div class="section-head">
                        <div>
                            <span class="section-kicker">{{ t('admin.title') }}</span>
                            <h2>{{ t('admin.users') }}</h2>
                            <p class="muted">{{ t('admin.accountCount', { count: users.length }) }}</p>
                        </div>
                        <div class="section-actions">
                            <n-input v-model:value="userSearch" clearable :placeholder="t('admin.searchUsers')">
                                <template #prefix><n-icon><SearchOutline /></n-icon></template>
                            </n-input>
                            <n-button v-if="canUpdateUsers" type="primary" @click="openCreateUser">
                                <template #icon><n-icon><AddOutline /></n-icon></template>
                                {{ t('admin.createUser') }}
                            </n-button>
                            <n-tooltip>
                                <template #trigger>
                                    <n-button :loading="refreshing" :aria-label="t('admin.refreshUsers')" @click="refresh(loadUsers)">
                                        <template #icon><n-icon><RefreshOutline /></n-icon></template>
                                    </n-button>
                                </template>
                                {{ t('common.refresh') }}
                            </n-tooltip>
                        </div>
                    </div>
                    <div class="management-grid admin-workspace-grid">
                        <div class="list-pane admin-workspace-pane admin-selector-pane">
                            <button
                                v-for="u in filteredUsers"
                                :key="u.id"
                                class="list-card"
                                :class="{ active: selectedUser?.id === u.id }"
                                @click="selectUser(u.id)"
                            >
                                <span class="card-main">{{ u.display_name || u.username }}</span>
                                <span class="card-sub">{{ u.email }}</span>
                                <span class="badge-row">
                                    <n-tag size="small" :type="userStatusTagType(u.status)">{{ userStatusLabel(u.status) }}</n-tag>
                                    <n-tag size="small" :type="u.email_verified ? 'success' : 'warning'">{{
                                        u.email_verified ? t('admin.emailVerified') : t('admin.emailUnverified')
                                    }}</n-tag>
                                    <n-tag v-if="String(u.self_permission_mask) === '-1'" size="small" type="error">{{ t('account.superAdmin') }}</n-tag>
                                    <n-tag v-else size="small">{{ userRoleNames(u.roles) }}</n-tag>
                                </span>
                            </button>
                            <n-empty v-if="filteredUsers.length === 0" :description="t('admin.noMatchingUsers')" />
                        </div>
                        <div class="detail-pane admin-workspace-pane admin-detail-pane" v-if="selectedUser">
                            <div class="detail-title-row">
                                <div>
                                    <h3>{{ selectedUser.display_name || selectedUser.username }}</h3>
                                    <span class="muted">@{{ selectedUser.username }}</span>
                                </div>
                                <n-tag :type="userStatusTagType(selectedUser.status)">{{ userStatusLabel(selectedUser.status) }}</n-tag>
                            </div>
                            <n-form ref="selectedUserFormRef" :model="selectedUser" :rules="selectedUserRules" label-placement="top" @submit.prevent="saveUserBasic">
                                <div class="form-grid">
                                    <n-form-item path="email" :label="t('admin.email')" :show-feedback="false">
                                        <AccountValidationInput
                                            v-model:value="selectedUser.email"
                                            :validation-rules="selectedUserRules.email"
                                            :validation-attempted="selectedUserValidationAttempted"
                                            :disabled="!canUpdateUsers"
                                            :input-props="{ autocomplete: 'email' }"
                                            :placeholder="t('placeholder.email')"
                                        />
                                    </n-form-item>
                                    <n-form-item path="display_name" :label="t('admin.displayName')">
                                        <n-input v-model:value="selectedUser.display_name" :disabled="!canUpdateUsers" :placeholder="t('placeholder.displayName')" />
                                    </n-form-item>
                                    <n-form-item :label="t('admin.accountStatus')">
                                        <n-select v-model:value="selectedUser.status" :disabled="!canDisableUsers" :options="userStatusOptions" />
                                    </n-form-item>
                                    <n-form-item :label="t('admin.emailStatus')">
                                        <label class="checkline"><n-switch v-model:value="selectedUser.email_verified" :disabled="!canUpdateUsers" /> {{ t('profile.verified') }}</label>
                                    </n-form-item>
                                </div>
                                <n-button v-if="canUpdateUsers" attr-type="submit" type="primary" :loading="savingAction === 'user-basic'">{{ t('admin.saveBasic') }}</n-button>
                            </n-form>
                            <n-divider />
                            <h4 v-if="canUpdateUsers">{{ t('admin.resetPassword') }}</h4>
                            <n-form v-if="canUpdateUsers" ref="passwordFormRef" :model="passwordForm" :rules="passwordConfirmationRules" label-placement="top" @submit.prevent="resetPassword">
                                <div class="form-grid">
                                    <n-form-item path="password" :label="t('login.newPassword')" :show-feedback="false">
                                        <PasswordRequirementsInput
                                            v-model:value="passwordForm.password"
                                            :validation-rules="passwordConfirmationRules.password"
                                            :validation-attempted="passwordValidationAttempted"
                                            type="password"
                                            show-password-on="click"
                                            :input-props="{ autocomplete: 'new-password' }"
                                            :placeholder="t('admin.newPasswordHint')"
                                        />
                                    </n-form-item>
                                    <n-form-item path="confirm_password" :label="t('login.confirmNewPassword')" :show-feedback="false">
                                        <AccountValidationInput
                                            v-model:value="passwordForm.confirm_password"
                                            :validation-rules="passwordConfirmationRules.confirm_password"
                                            :validation-attempted="passwordValidationAttempted"
                                            type="password"
                                            show-password-on="click"
                                            :input-props="{ autocomplete: 'new-password' }"
                                            :placeholder="t('hint.passwordConfirmation')"
                                        />
                                    </n-form-item>
                                </div>
                                <n-button attr-type="submit" :loading="savingAction === 'reset-password'">{{ t('admin.resetPassword') }}</n-button>
                            </n-form>
                            <div v-if="canManagePermissions">
                                <h4>{{ t('admin.role') }}</h4>
                                <div class="toolbar compact">
                                    <n-select v-model:value="userRoles" multiple :options="roleOptions" :placeholder="t('admin.selectRole')" />
                                    <n-button @click="saveRoles">{{ t('admin.saveRoles') }}</n-button>
                                </div>
                                <h4>{{ t('admin.directPermissions') }}</h4>
                                <div v-if="!selectedUserIsSuper" class="permission-box">
                                    <n-checkbox-group v-model:value="directPermissionCodes">
                                        <div class="permission-grid check-grid">
                                            <n-checkbox v-for="p in assignablePermissions" :key="p.code" :value="p.code">{{ permissionLabel(p.code) }}</n-checkbox>
                                        </div>
                                    </n-checkbox-group>
                                    <n-button type="warning" @click="saveDirectMask">{{ t('admin.saveDirectPermissions') }}</n-button>
                                </div>
                                <n-alert v-else type="info" :bordered="false">
                                    {{ t('admin.superAdminProtection') }}
                                </n-alert>
                            </div>
                            <n-alert v-else type="info" :bordered="false">{{ t('admin.permissionDenied') }}</n-alert>
                            <h4 v-if="selectedUser.tasks?.length">{{ t('admin.relatedTasks') }}</h4>
                            <div v-if="selectedUser.tasks?.length" class="mini-list related-task-list">
                                <div v-for="task in selectedUser.tasks" :key="task.id">
                                    <span class="detail-status-tag" :data-status="task.status">{{ taskStatusLabel(task.status) }}</span>
                                    {{ taskLabel(task) }}
                                </div>
                            </div>
                        </div>
                        <n-empty v-else class="detail-pane admin-workspace-pane admin-detail-pane" :description="t('admin.selectUser')" />
                    </div>
                </section>
            </div>

            <div v-if="section === 'roles' && canViewRoles" class="admin-stack admin-workspace-stack">
                <section class="admin-workspace">
                    <div class="section-head">
                        <div>
                            <span class="section-kicker">{{ t('admin.title') }}</span>
                            <h2>{{ t('admin.roles') }}</h2>
                            <p class="muted">{{ t('admin.roleCount', { count: roles.length }) }}</p>
                        </div>
                        <div class="section-actions">
                            <n-button v-if="canManagePermissions" type="primary" @click="openCreateRole">
                                <template #icon><n-icon><AddOutline /></n-icon></template>
                                {{ t('admin.createRole') }}
                            </n-button>
                            <n-button :loading="refreshing" :aria-label="t('admin.refreshRoles')" @click="refresh(loadBase)">
                                <template #icon><n-icon><RefreshOutline /></n-icon></template>
                            </n-button>
                        </div>
                    </div>
                    <div class="management-grid admin-workspace-grid">
                        <div class="list-pane admin-workspace-pane admin-selector-pane">
                            <button v-for="r in roles" :key="r.id" class="list-card" :class="{ active: selectedRole?.id === r.id }" @click="selectRole(r)">
                                <span class="card-main">{{ roleName(r) }}</span>
                                <span class="card-sub">{{ r.code }} · {{ r.enabled ? t('common.enabled') : t('common.disabled') }}</span>
                                <span class="card-sub">{{ t('admin.permissionCount', { count: r.permission_codes?.length || 0 }) }}</span>
                            </button>
                        </div>
                        <div class="detail-pane admin-workspace-pane admin-detail-pane" v-if="selectedRole">
                            <h3>{{ selectedRole.code }}</h3>
                            <n-form ref="selectedRoleFormRef" :model="selectedRole" :rules="roleRules" :disabled="!canManagePermissions" label-placement="top" @submit.prevent="saveRole">
                                <div class="form-grid">
                                    <n-form-item path="name" :label="t('admin.roleName')">
                                        <n-input v-if="selectedRole.system_role" :value="roleName(selectedRole)" disabled />
                                        <n-input v-else v-model:value="selectedRole.name" :placeholder="t('placeholder.roleName')" />
                                    </n-form-item>
                                    <n-form-item path="description" :label="t('admin.roleDescription')">
                                        <n-input v-if="selectedRole.system_role" :value="roleDescription(selectedRole)" disabled />
                                        <n-input v-else v-model:value="selectedRole.description" :placeholder="t('admin.roleDescriptionPlaceholder')" />
                                    </n-form-item>
                                    <n-form-item :label="t('admin.roleStatus')">
                                        <label class="checkline"><n-switch v-model:value="selectedRole.enabled" :disabled="selectedRole.system_role || !canManagePermissions" /> {{ t('common.enabled') }}</label>
                                    </n-form-item>
                                </div>
                            <n-divider />
                            <h4>{{ t('admin.permissionBits') }}</h4>
                            <n-checkbox-group v-model:value="selectedRolePermissionCodes" :disabled="selectedRole.system_role || !canManagePermissions">
                                <div class="permission-grid check-grid">
                                    <n-checkbox v-for="p in assignablePermissions" :key="p.code" :value="p.code">{{ permissionLabel(p.code) }}</n-checkbox>
                                </div>
                            </n-checkbox-group>
                                <div v-if="canManagePermissions && !selectedRole.system_role" class="toolbar">
                                    <n-button attr-type="submit" type="primary" :loading="savingAction === 'save-role'">{{ t('admin.saveRole') }}</n-button>
                                    <n-popconfirm v-if="!selectedRole.system_role" @positive-click="deleteRole">
                                        <template #trigger><n-button attr-type="button" type="error" secondary>{{ t('admin.deleteRole') }}</n-button></template>
                                        {{ t('admin.deleteRoleWarning') }}
                                    </n-popconfirm>
                                </div>
                            </n-form>
                        </div>
                        <n-empty v-else class="detail-pane admin-workspace-pane admin-detail-pane" :description="t('admin.selectRoleDetail')" />
                    </div>
                </section>
            </div>

            <div v-if="section === 'tasks'" ref="taskPanel" class="admin-stack admin-task-management" :class="{ 'has-selected-task': selectedTask }">
                <section class="panel elevated">
                    <button v-if="selectedTask" class="mobile-back" type="button" @click="backToTaskList">
                        <n-icon><ArrowBackOutline /></n-icon>{{ t('task.backToList') }}
                    </button>
                    <div class="section-head">
                        <div>
                            <span class="section-kicker">{{ t('admin.title') }}</span>
                            <h2>{{ t('admin.tasks') }}</h2>
                            <p class="muted">{{ t('admin.activeTaskCount', { count: activeTasks.length }) }}</p>
                        </div>
                        <div class="section-actions">
                            <div class="segmented-control" :aria-label="t('admin.taskScope')">
                                <button :class="{ active: taskScope === 'active' }" :aria-pressed="taskScope === 'active'" @click="taskScope = 'active'">{{ t('admin.active') }}</button>
                                <button v-if="canViewAllTasks" :class="{ active: taskScope === 'all' }" :aria-pressed="taskScope === 'all'" @click="taskScope = 'all'">{{ t('admin.all') }}</button>
                            </div>
                            <n-button :loading="refreshing" :aria-label="t('admin.refreshTasks')" @click="refresh(loadTasks)">
                                <template #icon><n-icon><RefreshOutline /></n-icon></template>
                            </n-button>
                        </div>
                    </div>
                    <div class="task-filter-bar">
                        <n-input
                            v-model:value="taskSearch"
                            clearable
                            :placeholder="t('admin.searchTasks')"
                            :aria-label="t('admin.searchTasks')"
                        >
                            <template #prefix><n-icon><SearchOutline /></n-icon></template>
                        </n-input>
                        <n-select
                            v-model:value="taskOwnerFilter"
                            clearable
                            filterable
                            :filter="filterTaskOwner"
                            :options="taskOwnerOptions"
                            :placeholder="t('admin.filterByOwner')"
                            :aria-label="t('admin.filterByOwner')"
                        />
                        <n-select
                            v-model:value="taskStatusFilter"
                            clearable
                            :options="taskStatusOptions"
                            :placeholder="t('admin.filterByStatus')"
                            :aria-label="t('admin.filterByStatus')"
                        />
                        <n-button v-if="taskFiltersActive" secondary @click="clearTaskFilters">{{ t('admin.clearTaskFilters') }}</n-button>
                    </div>
                    <div class="management-grid">
                        <div class="list-pane">
                            <button
                                v-for="task in visibleTasks"
                                :key="task.id"
                                class="list-card admin-task-item"
                                :class="{ active: selectedTask?.id === task.id }"
                                :data-status="task.status"
                                @click="selectTask(task.id)"
                            >
                                <span class="task-item-top">
                                    <span class="card-main">{{ taskLabel(task) }}</span>
                                    <span class="task-item-status" :data-status="task.status">{{ taskStatusLabel(task.status) }}</span>
                                </span>
                                <span class="card-sub">{{ t('admin.summaryPrefix', { summary: taskSummary(task) }) }}</span>
                                <span class="card-sub">{{ task.owner_username }} · {{ formatTime(task.updated_at) }}</span>
                            </button>
                            <n-empty v-if="visibleTasks.length === 0" :description="taskFiltersActive ? t('admin.noMatchingTasks') : t('admin.noTasks')" />
                        </div>
                        <div class="detail-pane" v-if="selectedTask">
                            <h3>{{ taskLabel(selectedTask) }}</h3>
                            <p class="task-summary task-summary-detail"><span>{{ t('admin.taskSummary') }}</span>{{ taskSummary(selectedTask) }}</p>
                            <p class="muted">{{ t('admin.owner', { username: selectedTask.owner_username, email: selectedTask.owner_email }) }}</p>
                            <div class="toolbar compact">
                                <span class="detail-status-tag" :data-status="selectedTask.status">{{ taskStatusLabel(selectedTask.status) }}</span>
                                <n-popconfirm v-if="canCancelSelectedTask" @positive-click="cancelSelectedTask">
                                    <template #trigger><n-button secondary>{{ t('admin.cancelAbnormalTask') }}</n-button></template>
                                    {{ t('admin.cancelTaskWarning') }}
                                </n-popconfirm>
                            </div>
                            <h4>{{ t('admin.timeline') }}</h4>
                            <div v-if="sortedEvents(selectedTask).length" class="timeline admin-task-timeline">
                                <article v-for="event in sortedEvents(selectedTask)" :key="event.id" class="timeline-event" :data-event="event.event_type">
                                    <span class="timeline-marker" :data-event="event.event_type"></span>
                                    <div class="event-card">
                                        <div class="event-head">
                                            <span class="event-status-tag" :data-event="event.event_type">
                                                {{ taskEventLabel(event.event_type) }}
                                            </span>
                                            <time>{{ formatTime(event.created_at) }}</time>
                                        </div>
                                        <strong class="event-summary">{{ taskEventSummary(event) }}</strong>
                                        <p v-if="taskEventDetail(event)" class="event-detail">{{ taskEventDetail(event) }}</p>
                                    </div>
                                </article>
                            </div>
                            <n-empty v-else :description="t('task.noAgentProgress')" />
                            <h4>{{ t('admin.certificate') }}</h4>
                            <div v-if="selectedTask.certificates?.length" class="mini-list">
                                <div v-for="c in selectedTask.certificates" :key="c.id">
                                    <n-tag size="small" :type="certificateTagType(c.status)">{{ certificateStatusLabel(c.status) }}</n-tag>
                                    {{ c.cert_fingerprint }}
                                </div>
                            </div>
                            <p v-else class="muted">{{ t('admin.certsPurgedAfterClose') }}</p>
                        </div>
                        <n-empty v-else class="detail-pane admin-task-placeholder" :description="t('admin.selectTask')" />
                    </div>
                </section>
            </div>

            <div v-if="section === 'certs'" class="admin-stack">
                <section class="panel elevated">
                    <div class="section-head">
                        <div>
                            <span class="section-kicker">{{ t('admin.title') }}</span>
                            <h2>{{ t('admin.certificates') }}</h2>
                            <p class="muted">{{ t('admin.activeCertificateCount', { count: certs.length }) }}</p>
                        </div>
                        <n-button :loading="certificatesLoading" :aria-label="t('admin.refreshCertificates')" @click="refresh(loadCerts)">
                            <template #icon><n-icon><RefreshOutline /></n-icon></template>
                        </n-button>
                    </div>
                    <div class="certificate-grid">
                        <article v-for="c in certs" :key="c.id" class="metric-card">
                            <n-tag size="small" :type="certificateTagType(c.status)">{{ certificateStatusLabel(c.status) }}</n-tag>
                            <button v-if="canViewTasks" class="link-title" @click="openTaskFromCert(c)">{{ taskLabel(c) }}</button>
                            <strong v-else>{{ taskLabel(c) }}</strong>
                            <span class="muted">{{ c.owner_username }} · {{ t('admin.issuerId', { id: c.issuer_id }) }}</span>
                            <code>{{ c.cert_fingerprint }}</code>
                            <span class="muted">{{ formatTime(c.not_before) }} - {{ formatTime(c.not_after) }}</span>
                        </article>
                        <n-empty v-if="certs.length === 0" :description="certificateEmptyDescription" />
                    </div>
                </section>
            </div>

            <div v-if="section === 'audit'" class="admin-stack">
                <section class="panel elevated">
                    <div class="section-head">
                        <div>
                            <span class="section-kicker">{{ t('admin.title') }}</span>
                            <h2>{{ t('admin.audit') }}</h2>
                            <p class="muted">{{ t('admin.recentAuditCount', { count: audit.length }) }}</p>
                        </div>
                        <n-button :loading="auditLoading" :aria-label="t('admin.refreshAudit')" @click="refresh(loadAudit)">
                            <template #icon><n-icon><RefreshOutline /></n-icon></template>
                        </n-button>
                    </div>
                    <div class="audit-filter">
                        <button type="button" :class="{ active: auditCategory === null }" :aria-pressed="auditCategory === null" @click="setAuditCategory(null)">{{ t('admin.auditCategoryAll') }}</button>
                        <button type="button" :class="{ active: auditCategory === 'SECURITY' }" :aria-pressed="auditCategory === 'SECURITY'" @click="setAuditCategory('SECURITY')">{{ t('admin.auditCategorySecurity') }}</button>
                        <button type="button" :class="{ active: auditCategory === 'ADMIN' }" :aria-pressed="auditCategory === 'ADMIN'" @click="setAuditCategory('ADMIN')">{{ t('admin.auditCategoryAdmin') }}</button>
                        <button type="button" :class="{ active: auditCategory === 'ACTIVITY' }" :aria-pressed="auditCategory === 'ACTIVITY'" @click="setAuditCategory('ACTIVITY')">{{ t('admin.auditCategoryActivity') }}</button>
                    </div>
                    <n-alert v-if="auditError" type="error">{{ auditError }}</n-alert>
                    <div v-else class="mini-list audit-list" :aria-busy="auditLoading">
                        <div v-for="a in audit" :key="a.id">
                            <n-tag size="small" :type="a.success ? 'success' : 'error'">{{ a.success ? t('common.success') : t('common.failure') }}</n-tag>
                            <n-tag v-if="a.category" size="small" :type="auditCategoryTagType(a.category)">{{ auditCategoryLabel(a.category) }}</n-tag>
                            {{ auditActionLabel(a.action) }} · {{ auditTarget(a) }}
                            <span class="muted">{{ t('admin.auditActor', { actor: auditActor(a) }) }} · {{ formatTime(a.created_at) }}</span>
                        </div>
                        <p v-if="!audit.length && !auditLoading" class="muted" role="status">{{ t('admin.noAudit') }}</p>
                    </div>
                    <div v-if="auditHasMore && !auditError" class="audit-more">
                        <n-button size="small" :loading="auditLoadingMore" @click="loadMoreAudit">{{ t('admin.auditLoadMore') }}</n-button>
                    </div>
                </section>
            </div>
            </template>
        </section>

        <n-modal v-model:show="createUserModal" :mask-closable="savingAction !== 'create-user'" :close-on-esc="savingAction !== 'create-user'">
            <div class="dialog-card dialog-compact" role="dialog" aria-modal="true" :aria-label="t('admin.createUser')">
                <div class="dialog-head">
                    <div>
                        <span class="section-kicker">{{ t('admin.newUserKicker') }}</span>
                        <h2>{{ t('admin.createUser') }}</h2>
                    </div>
                    <button class="icon-button" type="button" :disabled="savingAction === 'create-user'" :aria-label="t('common.close')" :title="t('common.close')" @click="createUserModal = false">
                        <n-icon><CloseOutline /></n-icon>
                    </button>
                </div>
                <n-form ref="createUserFormRef" :model="newUser" :rules="createUserRulesWithConfirmation" :disabled="savingAction === 'create-user'" label-placement="top" @submit.prevent="createUser">
                    <div class="form-grid wide">
                        <n-form-item path="username" :label="t('login.username')" :show-feedback="false">
                            <AccountValidationInput
                                v-model:value="newUser.username"
                                :validation-rules="createUserRulesWithConfirmation.username"
                                :validation-attempted="createUserValidationAttempted"
                                :input-props="{ autocomplete: 'username' }"
                                :placeholder="t('placeholder.username')"
                                autofocus
                            />
                        </n-form-item>
                        <n-form-item path="email" :label="t('admin.email')" :show-feedback="false">
                            <AccountValidationInput
                                v-model:value="newUser.email"
                                :validation-rules="createUserRulesWithConfirmation.email"
                                :validation-attempted="createUserValidationAttempted"
                                :input-props="{ autocomplete: 'email' }"
                                :placeholder="t('placeholder.email')"
                            />
                        </n-form-item>
                        <n-form-item path="display_name" :label="t('admin.displayNameOptional')">
                            <n-input v-model:value="newUser.display_name" :placeholder="t('placeholder.displayName')" />
                        </n-form-item>
                        <n-form-item path="password" :label="t('admin.initialPassword')" :show-feedback="false">
                            <PasswordRequirementsInput
                                v-model:value="newUser.password"
                                :validation-rules="createUserRulesWithConfirmation.password"
                                :validation-attempted="createUserValidationAttempted"
                                type="password"
                                show-password-on="click"
                                :input-props="{ autocomplete: 'new-password' }"
                                :placeholder="t('admin.minimumEight')"
                            />
                        </n-form-item>
                        <n-form-item path="confirm_password" :label="t('login.confirmPassword')" :show-feedback="false">
                            <AccountValidationInput
                                v-model:value="newUser.confirm_password"
                                :validation-rules="createUserRulesWithConfirmation.confirm_password"
                                :validation-attempted="createUserValidationAttempted"
                                type="password"
                                show-password-on="click"
                                :input-props="{ autocomplete: 'new-password' }"
                                :placeholder="t('hint.passwordConfirmation')"
                            />
                        </n-form-item>
                    </div>
                    <div class="dialog-actions">
                        <n-button :disabled="savingAction === 'create-user'" @click="createUserModal = false">{{ t('common.cancel') }}</n-button>
                        <n-button attr-type="submit" type="primary" :loading="savingAction === 'create-user'">
                            <template #icon><n-icon><AddOutline /></n-icon></template>
                            {{ t('admin.createUser') }}
                        </n-button>
                    </div>
                </n-form>
            </div>
        </n-modal>

        <n-modal v-model:show="createRoleModal" :mask-closable="savingAction !== 'create-role'" :close-on-esc="savingAction !== 'create-role'">
            <div class="dialog-card" role="dialog" aria-modal="true" :aria-label="t('admin.createRole')">
                <div class="dialog-head">
                    <div>
                        <span class="section-kicker">{{ t('admin.newRoleKicker') }}</span>
                        <h2>{{ t('admin.createRole') }}</h2>
                    </div>
                    <button class="icon-button" type="button" :disabled="savingAction === 'create-role'" :aria-label="t('common.close')" :title="t('common.close')" @click="createRoleModal = false">
                        <n-icon><CloseOutline /></n-icon>
                    </button>
                </div>
                <n-form ref="createRoleFormRef" :model="newRole" :rules="roleRules" :disabled="savingAction === 'create-role'" label-placement="top" @submit.prevent="createRole">
                    <div class="form-grid wide">
                        <n-form-item path="code" :label="t('admin.roleCode')">
                            <n-input v-model:value="newRole.code" :placeholder="t('placeholder.roleCode')" />
                        </n-form-item>
                        <n-form-item path="name" :label="t('admin.roleName')">
                            <n-input v-model:value="newRole.name" :placeholder="t('placeholder.roleName')" />
                        </n-form-item>
                        <n-form-item path="description" :label="t('admin.roleDescriptionPlaceholder')">
                            <n-input v-model:value="newRole.description" :placeholder="t('admin.rolePurpose')" />
                        </n-form-item>
                    </div>
                    <n-form-item :label="t('admin.permissionBits')">
                        <n-checkbox-group v-model:value="newRolePermissionCodes">
                            <div class="permission-grid check-grid">
                                <n-checkbox v-for="permission in assignablePermissions" :key="permission.code" :value="permission.code">
                                    {{ permissionLabel(permission.code) }}
                                </n-checkbox>
                            </div>
                        </n-checkbox-group>
                    </n-form-item>
                    <div class="dialog-actions">
                        <n-button :disabled="savingAction === 'create-role'" @click="createRoleModal = false">{{ t('common.cancel') }}</n-button>
                        <n-button attr-type="submit" type="primary" :loading="savingAction === 'create-role'">
                            <template #icon><n-icon><AddOutline /></n-icon></template>
                            {{ t('admin.createRole') }}
                        </n-button>
                    </div>
                </n-form>
            </div>
        </n-modal>

    </main>
</template>
