<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { NDropdown, useMessage, type FormInst, type FormRules } from 'naive-ui'
import { useRoute, useRouter } from 'vue-router'
import {
    AddOutline,
    ArrowBackOutline,
    ArrowUndoOutline,
    CheckmarkCircleOutline,
    ChatbubbleEllipsesOutline,
    CloseOutline,
    CloudDownloadOutline,
    CreateOutline,
    DesktopOutline,
    EllipsisHorizontalOutline,
    FolderOpenOutline,
    FolderOutline,
    InformationCircleOutline,
    KeyOutline,
    MailOutline,
    PulseOutline,
    RefreshOutline,
    SearchOutline,
    TerminalOutline
} from '@vicons/ionicons5'
import { api, download } from '../api/http'
import { formatDateTime, useI18n } from '../i18n'
import { taskEventDetail, taskEventLabel, taskEventSummary, taskStatusLabel } from '../i18n/labels'
import { PERMISSIONS, useSession } from '../stores/session'
import { limits, predicateRule, validateForm, validOptionalText } from '../validation'
import TaskSidebarItem from '../components/TaskSidebarItem.vue'
import PageLoadState from '../components/PageLoadState.vue'
import TaskAgentMessages from '../components/TaskAgentMessages.vue'

type StreamState = 'connecting' | 'connected' | 'reconnecting'
type TaskFolder = { id: number; name: string; task_ids: number[] }

const tasks = ref<any[]>([])
const initialLoading = ref(true)
const current = ref<any | null>(null)
const creating = ref(false)
const confirming = ref(false)
const confirmingTaskId = ref<number | null>(null)
const cancelling = ref(false)
const cancellingTaskId = ref<number | null>(null)
const savingTask = ref(false)
const streamState = ref<StreamState>('connecting')
const newTask = ref({ title: '', summary: '', email_notifications_enabled: false })
const taskForm = ref({ title: '', summary: '' })
const createModal = ref(false)
const editModal = ref(false)
const editingTaskId = ref<number | null>(null)
const packageModal = ref(false)
const packageLinkModal = ref(false)
const credentialResetModal = ref(false)
const credentialResetAcknowledged = ref(false)
const credentialResetLoading = ref(false)
const rejectModal = ref(false)
const rejectReason = ref('')
const rejecting = ref(false)
const createFormRef = ref<FormInst | null>(null)
const editFormRef = ref<FormInst | null>(null)
const rejectFormRef = ref<FormInst | null>(null)
const packageLinkInfo = ref<any | null>(null)
const linkLoading = ref('')
const downloadingPlatform = ref('')
const taskMailSaving = ref(false)
const defaultTaskMailEnabled = ref(true)
const mobileDetailOpen = ref(false)
const newProgress = ref(false)
const detailPanel = ref<HTMLElement | null>(null)
const taskSearch = ref('')
const folders = ref<TaskFolder[]>([])
const foldersLoaded = ref(false)
const foldersError = ref(false)
const expandedFolders = ref<number[]>([])
const folderModal = ref(false)
const folderForm = ref({ name: '' })
const folderFormRef = ref<FormInst | null>(null)
const editingFolderId = ref<number | null>(null)
const savingFolder = ref(false)
const deletingFolder = ref<TaskFolder | null>(null)
const deletingFolderBusy = ref(false)
const membershipTask = ref<any | null>(null)
const selectedFolderIds = ref<number[]>([])
const savingMembership = ref(false)
const removingMemberships = ref(new Set<string>())
const message = useMessage()
const messageTask = ref<any | null>(null)
const messageRevision = ref(0)
const messageTarget = computed(() => messageTask.value ? {
    ...messageTask.value,
    status: tasks.value.find((task) => task.id === messageTask.value.id)?.status || messageTask.value.status
} : null)
const route = useRoute()
const router = useRouter()
const session = useSession()
const { t } = useI18n()
const folderRules = computed<FormRules>(() => ({
    name: [predicateRule(
        (value) => {
            const raw = String(value || '')
            const name = raw.trim().normalize('NFC')
            return name.length > 0 && Array.from(name).length <= 80 && !/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(raw)
        },
        t('task.folderNameInvalid')
    )]
}))
const folderMenuOptions = computed(() => [
    { key: 'rename', label: t('task.renameFolder') },
    { key: 'delete', label: t('task.deleteFolder') }
])
const taskRules = computed<FormRules>(() => ({
    title: [predicateRule(
        (value) => validOptionalText(value, limits.taskTitle, false),
        t('validation.taskTitleInvalid')
    )],
    summary: [predicateRule(
        (value) => validOptionalText(value, limits.taskSummary),
        t('validation.taskSummaryInvalid')
    )]
}))
const rejectRules = computed<FormRules>(() => ({
    reason: [predicateRule(
        (value) => validOptionalText(value, limits.taskReason),
        t('validation.taskReasonInvalid')
    )]
}))
const rejectFormModel = computed(() => ({ reason: rejectReason.value }))
const groupDefs = [
    { key: 'active', statuses: ['PENDING_CONFIRMATION', 'RUNNING', 'CREATED'], tone: 'info' as const },
    { key: 'abnormal', statuses: ['NEED_USER_ACTION', 'BLOCKED', 'FAILED'], tone: 'warning' as const },
    { key: 'done', statuses: ['CONFIRMED_DONE', 'CANCELLED', 'EXPIRED'], tone: 'default' as const }
]
const defaultOpenGroups = ['active', 'abnormal']
const terminalStatuses = new Set(['CONFIRMED_DONE', 'CANCELLED', 'EXPIRED'])
const emailNotificationLockReason = computed(() => t('profile.emailNotificationLocked'))
let es: EventSource | null = null
let streamRefreshRunning = false
let streamRefreshPending = false
let streamRefreshTimer: number | undefined
let streamReopenTimer: number | undefined
let selectRequest = 0
let listRequest = 0
let relativeTimeTimer: number | undefined
let folderRequest = 0
let folderRefreshTimer: number | undefined
let disposed = false
const relativeNow = ref(Date.now())

const canChangeCurrent = computed(() => current.value && !terminalStatuses.has(current.value.status))
const canCreateTask = computed(() => session.hasPermission(PERMISSIONS.PERM_TASK_CREATE))
const canUpdateTask = computed(() => session.hasPermission(PERMISSIONS.PERM_TASK_UPDATE_OWN))
const canConfirmTask = computed(() => session.hasPermission(PERMISSIONS.PERM_TASK_CONFIRM_OWN))
const canCancelTask = computed(() => session.hasPermission(PERMISSIONS.PERM_TASK_CANCEL_OWN))
const canDownloadPackage = computed(() => session.hasPermission(PERMISSIONS.PERM_TASK_PACKAGE_DOWNLOAD))
const canConfigureNotifications = computed(() => session.hasPermission(PERMISSIONS.PERM_NOTIFICATION_CONFIG_OWN))
const canUseEmailNotifications = computed(() => Boolean(session.user?.emailVerified || session.user?.email_verified))
const activeTaskCount = computed(() => tasks.value.filter((task) => !terminalStatuses.has(task.status)).length)
const filteredTasks = computed(() => {
    const query = taskSearch.value.trim().toLocaleLowerCase()
    if (!query) return tasks.value
    return tasks.value.filter((task) =>
        [task.title, task.summary].some((value) => String(value || '').toLocaleLowerCase().includes(query))
    )
})
const folderGroups = computed(() => {
    const query = taskSearch.value.trim().toLocaleLowerCase()
    return folders.value.map((folder) => {
        const ids = new Set(folder.task_ids)
        const source = query && folder.name.toLocaleLowerCase().includes(query) ? tasks.value : filteredTasks.value
        return { ...folder, items: source.filter((task) => ids.has(task.id)).sort(compareFolderTasks) }
    }).filter((folder) => !query || folder.items.length || folder.name.toLocaleLowerCase().includes(query))
})

function compareFolderTasks(left: any, right: any) {
    const rank = (status: string) => {
        if (['PENDING_CONFIRMATION', 'NEED_USER_ACTION', 'BLOCKED', 'FAILED'].includes(status)) return 0
        if (['CREATED', 'RUNNING'].includes(status)) return 1
        if (status === 'CONFIRMED_DONE') return 2
        return 3
    }
    return rank(left.status) - rank(right.status)
        || String(right.updated_at || right.created_at).localeCompare(String(left.updated_at || left.created_at))
        || Number(right.id) - Number(left.id)
}

async function loadFolders() {
    const request = ++folderRequest
    try {
        const result = await api<{ folders: TaskFolder[] }>('/task-folders')
        if (disposed || request !== folderRequest) return
        const known = new Set(folders.value.map((folder) => folder.id))
        const next = result.folders
        expandedFolders.value = [...new Set([
            ...expandedFolders.value.filter((id) => next.some((folder) => folder.id === id)),
            ...next.filter((folder) => !known.has(folder.id)).map((folder) => folder.id)
        ])]
        folders.value = next
        foldersError.value = false
    } catch {
        if (!disposed && request === folderRequest) foldersError.value = true
    } finally {
        if (!disposed && request === folderRequest) foldersLoaded.value = true
    }
}

function queueFolderRefresh() {
    if (folderRefreshTimer || disposed) return
    folderRefreshTimer = window.setTimeout(() => {
        folderRefreshTimer = undefined
        void loadFolders()
    }, 200)
}

function openFolder(folder?: TaskFolder) {
    editingFolderId.value = folder?.id ?? null
    folderForm.value = { name: folder?.name || '' }
    folderModal.value = true
}

async function saveFolder() {
    if (savingFolder.value || !await validateForm(folderFormRef)) return
    savingFolder.value = true
    try {
        const id = editingFolderId.value
        const folder = await api<TaskFolder>(id === null ? '/task-folders' : `/task-folders/${id}`, {
            method: id === null ? 'POST' : 'PUT',
            body: JSON.stringify({ name: folderForm.value.name.trim() })
        })
        if (id === null && membershipTask.value) selectedFolderIds.value.push(folder.id)
        folderModal.value = false
        await loadFolders()
    } catch (error: any) {
        message.error(error.message)
    } finally {
        savingFolder.value = false
    }
}

function chooseFolderAction(key: string, folder: TaskFolder) {
    if (key === 'rename') openFolder(folder)
    if (key === 'delete') deletingFolder.value = folder
}

async function deleteFolder() {
    if (!deletingFolder.value || deletingFolderBusy.value) return
    deletingFolderBusy.value = true
    try {
        await api(`/task-folders/${deletingFolder.value.id}`, { method: 'DELETE' })
        deletingFolder.value = null
        await loadFolders()
    } catch (error: any) {
        message.error(error.message)
    } finally {
        deletingFolderBusy.value = false
    }
}

async function openTaskFolders() {
    const task = current.value
    if (!task) return
    await loadFolders()
    if (foldersError.value) return
    selectedFolderIds.value = folders.value.filter((folder) => folder.task_ids.includes(task.id)).map((folder) => folder.id)
    membershipTask.value = task
}

async function saveTaskFolders() {
    if (!membershipTask.value || savingMembership.value || foldersError.value) return
    savingMembership.value = true
    try {
        await api(`/tasks/${membershipTask.value.id}/folders`, {
            method: 'PUT', body: JSON.stringify({ folder_ids: selectedFolderIds.value })
        })
        membershipTask.value = null
        await loadFolders()
    } catch (error: any) {
        message.error(error.message)
    } finally {
        savingMembership.value = false
    }
}

async function removeFromFolder(folderId: number, taskId: number) {
    const key = `${folderId}:${taskId}`
    if (removingMemberships.value.has(key)) return
    removingMemberships.value.add(key)
    try {
        await api(`/task-folders/${folderId}/tasks/${taskId}`, { method: 'DELETE' })
        await loadFolders()
    } catch (error: any) {
        message.error(error.message)
    } finally {
        removingMemberships.value.delete(key)
    }
}
const groups = computed(() => {
    return groupDefs
        .map((def) => {
            const items = filteredTasks.value
                .filter((task) => def.statuses.includes(task.status))
                .sort((left, right) => {
                    if (def.key === 'active') {
                        const pendingOrder = Number(right.status === 'PENDING_CONFIRMATION')
                            - Number(left.status === 'PENDING_CONFIRMATION')
                        if (pendingOrder) return pendingOrder
                    }
                    return String(right.updated_at || right.created_at).localeCompare(
                        String(left.updated_at || left.created_at)
                    )
                })
            const label =
                def.key === 'active'
                    ? t('task.group.active')
                    : def.key === 'abnormal'
                        ? t('task.group.abnormal')
                        : t('task.group.done')
            return { key: def.key, tone: def.tone, label, items }
        })
        .filter((group) => group.items.length > 0)
})
const currentTitle = computed(() => taskDisplayTitle(current.value))
const currentSummary = computed(() => taskDisplaySummary(current.value))
const allCurrentEvents = computed(() => sortedEvents(current.value?.events))
const currentEvents = computed(() => allCurrentEvents.value.filter((event) => event.event_type !== 'STATUS_CHECKED'))
const latestUserAction = computed(() => allCurrentEvents.value.find(
    (event) => event.event_type === 'NEED_USER_ACTION'
))
const streamLabel = computed(() => {
    if (streamState.value === 'connected') return t('task.realtime')
    if (streamState.value === 'reconnecting') return t('task.reconnecting')
    return t('task.connecting')
})

async function load(preserveScroll = false) {
    const listVersion = ++listRequest
    const selectionVersion = selectRequest
    const panel = detailPanel.value
    const previousTop = panel?.scrollTop || 0
    const previousHeight = panel?.scrollHeight || 0
    const previousTaskId = current.value?.id

    const listed = await api<any[]>('/tasks')
    if (disposed || listVersion !== listRequest) return
    tasks.value = listed
    if (selectionVersion !== selectRequest) return
    const requestedTaskId = Number(route.params.taskId || 0)
    const selected = requestedTaskId ? { id: requestedTaskId } : (
        (previousTaskId ? tasks.value.find((task) => task.id === previousTaskId) : null) ||
        tasks.value.find((task) => !terminalStatuses.has(task.status)) ||
        tasks.value[0])
    if (selected) {
        const request = ++selectRequest
        const detail = await api<any>(`/tasks/${selected.id}`)
        if (disposed || request !== selectRequest || listVersion !== listRequest) return
        current.value = detail
        if (!editModal.value) syncTaskForm()
        if (requestedTaskId) mobileDetailOpen.value = true
    } else {
        current.value = null
        mobileDetailOpen.value = false
    }

    if (preserveScroll && selected?.id === previousTaskId) {
        await nextTick()
        const nextPanel = detailPanel.value
        if (nextPanel) {
            const insertedHeight = Math.max(0, nextPanel.scrollHeight - previousHeight)
            nextPanel.scrollTop = previousTop + insertedHeight
        }
    }
}

async function select(task: any) {
    const request = ++selectRequest
    let detail: any
    try {
        detail = await api<any>(`/tasks/${task.id}`)
    } catch (error: any) {
        if (!disposed && request === selectRequest) message.error(error?.message || String(error))
        return
    }
    if (disposed || request !== selectRequest) return
    current.value = detail
    if (Number(route.params.taskId || 0) !== Number(detail.id)) {
        await router.replace({ path: `/app/tasks/${detail.id}`, query: route.query })
    }
    syncTaskForm()
    newProgress.value = false
    mobileDetailOpen.value = true
    await nextTick()
    if (detailPanel.value) detailPanel.value.scrollTop = 0
}

async function backToList() {
    mobileDetailOpen.value = false
    await router.replace({ path: '/tasks', query: route.query })
}

function syncTaskForm() {
    taskForm.value = {
        title: current.value?.title || '',
        summary: current.value?.summary || ''
    }
}

function taskDisplayTitle(task: any) {
    const title = String(task?.title || '').trim()
    return title || t('task.untitled', { suffix: String(task?.task_key || '').slice(-6) })
}

function taskDisplaySummary(task: any) {
    return String(task?.summary || '').trim() || t('task.noSummary')
}

function eventSummary(event: any) {
    return taskEventSummary(event)
}

function eventDetail(event: any) {
    return taskEventDetail(event)
}

function sortedEvents(events: any[] = []) {
    return [...events].sort((a, b) => Number(b.id || 0) - Number(a.id || 0))
}

function formatTime(value: string | null | undefined, fallback?: string) {
    return formatDateTime(value, false, fallback)
}

function relativeTime(value: string | null | undefined) {
    if (!value) return t('task.noUpdate')
    const date = new Date(value)
    if (Number.isNaN(date.getTime())) return String(value)
    const seconds = Math.max(0, Math.floor((relativeNow.value - date.getTime()) / 1000))
    if (seconds < 60) return t('task.updatedNow')
    if (seconds < 3600) return t('task.updatedMinutes', { count: Math.floor(seconds / 60) })
    if (seconds < 86400) return t('task.updatedHours', { count: Math.floor(seconds / 3600) })
    if (seconds < 604800) return t('task.updatedDays', { count: Math.floor(seconds / 86400) })
    return formatTime(value)
}

function openCreateTask() {
    newTask.value = {
        title: '',
        summary: '',
        email_notifications_enabled: canUseEmailNotifications.value && defaultTaskMailEnabled.value
    }
    createModal.value = true
}

async function createTask() {
    if (creating.value || !await validateForm(createFormRef)) return
    creating.value = true
    try {
        if (!canUseEmailNotifications.value) newTask.value.email_notifications_enabled = false
        const body = canConfigureNotifications.value ? newTask.value
            : { title: newTask.value.title, summary: newTask.value.summary }
        current.value = await api('/tasks', { method: 'POST', body: JSON.stringify(body) })
    } catch (error: any) {
        message.error(error?.message || String(error))
        creating.value = false
        return
    }
    creating.value = false
    createModal.value = false
    newTask.value = { title: '', summary: '', email_notifications_enabled: canUseEmailNotifications.value }
    syncTaskForm()
    mobileDetailOpen.value = true
    message.success(t('task.created'))
    await router.replace({ path: `/app/tasks/${current.value.id}` })
    await nextTick()
    packageModal.value = canDownloadPackage.value
    try {
        await load()
    } catch (error: any) {
        message.error(error?.message || String(error))
    }
}

async function confirmDone() {
    if (!current.value || confirming.value || current.value.id !== confirmingTaskId.value) return
    confirming.value = true
    try {
        await api(`/tasks/${current.value.id}/confirm`, { method: 'POST' })
        await load()
        message.success(t('task.confirmed'))
    } catch (error: any) {
        message.error(error.message)
    } finally {
        confirming.value = false
    }
}

function openReject() {
    rejectReason.value = ''
    rejectModal.value = true
}

async function rejectAcceptance() {
    if (!current.value || rejecting.value || !await validateForm(rejectFormRef)) return
    rejecting.value = true
    try {
        await api(`/tasks/${current.value.id}/reject-acceptance`, {
            method: 'POST',
            body: JSON.stringify({ reason: rejectReason.value.trim() })
        })
        rejectModal.value = false
        rejectReason.value = ''
        message.success(t('task.rejectSubmitted'))
        await load()
    } catch (error: any) {
        message.error(error?.message || String(error))
    } finally {
        rejecting.value = false
    }
}

async function cancelTask() {
    if (!current.value || !canChangeCurrent.value || cancelling.value || current.value.id !== cancellingTaskId.value) return
    cancelling.value = true
    try {
        await api(`/tasks/${current.value.id}/cancel`, { method: 'POST' })
        await load()
        message.success(t('task.cancelled'))
    } catch (error: any) {
        message.error(error.message)
    } finally {
        cancelling.value = false
    }
}

function openCredentialReset() {
    credentialResetAcknowledged.value = false
    credentialResetModal.value = true
}

async function resetTaskCredentials() {
    if (!current.value || !canChangeCurrent.value || !credentialResetAcknowledged.value || credentialResetLoading.value) return
    credentialResetLoading.value = true
    try {
        const result = await api<any>(`/tasks/${current.value.id}/credentials/revoke-all`, {
            method: 'POST',
            body: JSON.stringify({ confirmation: 'REVOKE_ALL_TASK_CREDENTIALS' })
        })
        await load()
        credentialResetModal.value = false
        credentialResetAcknowledged.value = false
        message.success(t('task.credentialResetSuccess', { count: result.revoked_credentials }))
    } catch (error: any) {
        message.error(error.message)
    } finally {
        credentialResetLoading.value = false
    }
}

function openEditTask() {
    syncTaskForm()
    editingTaskId.value = current.value?.id ?? null
    editModal.value = true
}

async function saveTaskInfo() {
    if (!editingTaskId.value || savingTask.value || !await validateForm(editFormRef)) return
    savingTask.value = true
    try {
        await api(`/tasks/${editingTaskId.value}`, { method: 'PUT', body: JSON.stringify(taskForm.value) })
        await load()
        editModal.value = false
        message.success(t('task.saved'))
    } catch (error: any) {
        message.error(error.message)
    } finally {
        savingTask.value = false
    }
}

async function updateTaskMail(enabled: boolean) {
    if (!current.value || taskMailSaving.value) return
    const taskId = current.value.id
    if (enabled && !canUseEmailNotifications.value) {
        message.warning(emailNotificationLockReason.value)
        return
    }
    taskMailSaving.value = true
    try {
        await api(`/tasks/${taskId}/notification`, {
            method: 'PUT',
            body: JSON.stringify({ email_notifications_enabled: enabled })
        })
        await load()
    } catch (error: any) {
        message.error(error.message)
    } finally {
        taskMailSaving.value = false
    }
}

function platformLabel(platform: string) {
    return platform === 'windows' ? 'Windows' : 'Linux'
}

async function downloadPackage(platform: 'linux' | 'windows') {
    if (!current.value || downloadingPlatform.value) return
    downloadingPlatform.value = platform
    try {
        await download(
            `/tasks/${current.value.id}/package?platform=${platform}`,
            `nact-${platform}.zip`,
            { method: 'POST' }
        )
    } catch (error: any) {
        message.error(error.message)
    } finally {
        downloadingPlatform.value = ''
    }
}

async function requestPackageLink(platform: 'linux' | 'windows') {
    if (!current.value || !canChangeCurrent.value || linkLoading.value) return
    linkLoading.value = platform
    try {
        packageLinkInfo.value = await api(`/tasks/${current.value.id}/package-link?platform=${platform}`, { method: 'POST' })
        packageModal.value = false
        packageLinkModal.value = true
        try {
            await copyText(packageLinkInfo.value.command)
            message.success(t('task.packageCommandCopied', { platform: platformLabel(platform) }))
        } catch {
            message.warning(t('task.packageLinkManualCopy'))
        }
    } catch (error: any) {
        message.error(error.message)
    } finally {
        linkLoading.value = ''
    }
}

async function copyText(value: string) {
    if (navigator.clipboard?.writeText) {
        try {
            await navigator.clipboard.writeText(value)
            return
        } catch {
        }
    }
    const textarea = document.createElement('textarea')
    textarea.value = value
    textarea.setAttribute('readonly', '')
    textarea.style.position = 'fixed'
    textarea.style.opacity = '0'
    document.body.appendChild(textarea)
    textarea.select()
    const copied = document.execCommand('copy')
    document.body.removeChild(textarea)
    if (!copied) throw new Error('COPY_FAILED')
}

async function copyValue(value: string, success: string) {
    try {
        await copyText(value)
        message.success(success)
    } catch {
        message.error(t('common.copyFailed'))
    }
}

function showNewestProgress() {
    newProgress.value = false
    detailPanel.value?.scrollTo({ top: 0, behavior: 'smooth' })
}

async function refreshFromStream() {
    if (streamRefreshRunning) {
        streamRefreshPending = true
        return
    }
    streamRefreshRunning = true
    try {
        do {
            streamRefreshPending = false
            const preserveScroll = Boolean(detailPanel.value && detailPanel.value.scrollTop > 96)
            if (preserveScroll) newProgress.value = true
            await load(preserveScroll)
        } while (streamRefreshPending)
    } catch {
    } finally {
        streamRefreshRunning = false
    }
}

function queueStreamRefresh() {
    if (streamRefreshTimer) return
    streamRefreshTimer = window.setTimeout(() => {
        streamRefreshTimer = undefined
        void refreshFromStream()
    }, 200)
}

function applyStatusCheck(event: MessageEvent) {
    try {
        const update = JSON.parse(String(event.data || '{}'))
        const taskId = Number(update.task_id || 0)
        const checkedAt = String(update.checked_at || '')
        if (!taskId || !checkedAt) return
        const listed = tasks.value.find((task) => Number(task.id) === taskId)
        if (listed) listed.last_status_checked_at = checkedAt
        if (Number(current.value?.id) === taskId) {
            current.value.last_status_checked_at = checkedAt
        }
    } catch {
    }
}

onMounted(async () => {
    await session.load().catch(() => undefined)
    if (disposed) return
    if (canConfigureNotifications.value) {
        try {
            const defaults = await api<any>('/notifications/settings')
            defaultTaskMailEnabled.value = Boolean(defaults.default_task_email_enabled)
        } catch (error: any) {
            message.error(error.message)
        }
    }
    relativeTimeTimer = window.setInterval(() => {
        relativeNow.value = Date.now()
    }, 60000)
    void loadFolders()
    try {
        await load()
        initialLoading.value = false
    } catch (error: any) {
        if (disposed) return
        message.error(error.message)
        if (error.status === 403 || error.status === 404) {
            initialLoading.value = false
        } else if (error.status !== 401 && session.authenticated) {
            await router.replace({ path: '/service-unavailable', query: { next: route.fullPath } })
            return
        } else {
            return
        }
    }
    connectStream()
})

function connectStream() {
    if (disposed) return
    es?.close()
    es = new EventSource('/api/tasks/stream', { withCredentials: true })
    es.onopen = () => {
        const wasDown = streamState.value === 'reconnecting'
        streamState.value = 'connected'
        if (wasDown) {
            messageRevision.value++
            queueStreamRefresh()
            queueFolderRefresh()
        }
    }
    es.onerror = () => {
        streamState.value = 'reconnecting'
        if (es && es.readyState === EventSource.CLOSED && streamReopenTimer === undefined) {
            streamReopenTimer = window.setTimeout(() => {
                streamReopenTimer = undefined
                connectStream()
            }, 5000)
        }
    }
    es.addEventListener('task-updated', queueStreamRefresh)
    es.addEventListener('task-status-checked', applyStatusCheck)
    es.addEventListener('task-folders-updated', queueFolderRefresh)
    es.addEventListener('task-messages-updated', () => { messageRevision.value++ })
}

onBeforeUnmount(() => {
    disposed = true
    listRequest++
    selectRequest++
    folderRequest++
    es?.close()
    if (streamRefreshTimer) window.clearTimeout(streamRefreshTimer)
    if (streamReopenTimer) window.clearTimeout(streamReopenTimer)
    if (relativeTimeTimer) window.clearInterval(relativeTimeTimer)
    if (folderRefreshTimer) window.clearTimeout(folderRefreshTimer)
})

watch(
    canUseEmailNotifications,
    (verified) => {
        newTask.value.email_notifications_enabled = verified && defaultTaskMailEnabled.value
    },
    { immediate: true }
)

watch(
    () => route.params.taskId,
    async (value) => {
        const requestedTaskId = Number(value || 0)
        if (!requestedTaskId) {
            mobileDetailOpen.value = false
            return
        }
        if (Number(current.value?.id) === requestedTaskId) {
            mobileDetailOpen.value = true
            return
        }
        const task = tasks.value.find((item) => Number(item.id) === requestedTaskId)
        await select(task || { id: requestedTaskId })
    }
)
</script>

<template>
    <main class="page task-page" :class="{ 'mobile-detail-open': mobileDetailOpen }">
        <PageLoadState v-if="initialLoading" />
        <div v-else class="tasks-layout">
            <aside class="task-sidebar">
                <div class="task-sidebar-head">
                    <div>
                        <span class="section-kicker">{{ t('task.myTasks') }}</span>
                        <h1>{{ t('task.tasks') }}</h1>
                    </div>
                    <n-button v-if="canCreateTask" type="primary" size="small" @click="openCreateTask">
                        <template #icon><n-icon><AddOutline /></n-icon></template>
                        {{ t('task.new') }}
                    </n-button>
                </div>
                <div class="task-sidebar-status">
                    <span class="connection-state" :data-state="streamState" role="status" aria-live="polite">
                        <span class="connection-dot"></span>
                        {{ streamLabel }}
                    </span>
                    <span>{{ t('task.activeCount', { count: activeTaskCount }) }}</span>
                </div>
                <div class="task-sidebar-search">
                    <n-input
                        v-model:value="taskSearch"
                        clearable
                        :placeholder="t('task.searchPlaceholder')"
                        :aria-label="t('task.searchPlaceholder')"
                    >
                        <template #prefix><n-icon><SearchOutline /></n-icon></template>
                    </n-input>
                </div>
                <div class="task-sidebar-scroll">
                    <section class="task-folders" :aria-label="t('task.folders')">
                        <div class="task-folders-heading">
                            <h2>{{ t('task.folders') }}</h2>
                            <button class="icon-button" type="button" :title="t('task.newFolder')" :aria-label="t('task.newFolder')" @click="openFolder()">
                                <n-icon><AddOutline /></n-icon>
                            </button>
                        </div>
                        <div v-if="!foldersLoaded" class="folder-empty" role="status">{{ t('common.loading') }}</div>
                        <div v-else-if="foldersError" class="folder-empty" role="alert">
                            <span>{{ t('task.foldersLoadFailed') }}</span>
                            <n-button text size="small" @click="loadFolders">{{ t('common.refresh') }}</n-button>
                        </div>
                        <n-collapse v-else-if="folderGroups.length" v-model:expanded-names="expandedFolders" class="task-collapse folder-collapse">
                            <n-collapse-item v-for="folder in folderGroups" :key="folder.id" :name="folder.id" :data-folder-id="folder.id">
                                <template #header>
                                    <div class="task-group-header">
                                        <span class="task-group-label">
                                            <n-icon><FolderOutline /></n-icon>
                                            <span class="folder-name">{{ folder.name }}</span>
                                        </span>
                                        <span class="folder-count">{{ folder.items.length }}</span>
                                    </div>
                                </template>
                                <template #header-extra>
                                    <NDropdown trigger="click" :options="folderMenuOptions" @select="(key: string) => chooseFolderAction(key, folder)">
                                        <button class="icon-button folder-menu" type="button" :title="t('task.folderOptions', { name: folder.name })" :aria-label="t('task.folderOptions', { name: folder.name })" @click.stop>
                                            <n-icon><EllipsisHorizontalOutline /></n-icon>
                                        </button>
                                    </NDropdown>
                                </template>
                                <div v-if="folder.items.length" class="task-group-body">
                                    <TaskSidebarItem
                                        v-for="task in folder.items"
                                        :key="task.id"
                                        :task-id="task.id"
                                        :title="taskDisplayTitle(task)"
                                        :summary="taskDisplaySummary(task)"
                                        :status="task.status"
                                        :updated="relativeTime(task.updated_at || task.created_at)"
                                        :selected="current?.id === task.id"
                                        :remove-label="t('task.removeFromFolder', { name: taskDisplayTitle(task) })"
                                        :removing="removingMemberships.has(`${folder.id}:${task.id}`)"
                                        @select="select(task)"
                                        @remove="removeFromFolder(folder.id, task.id)"
                                    />
                                </div>
                                <p v-else class="folder-empty">{{ t('task.folderEmpty') }}</p>
                            </n-collapse-item>
                        </n-collapse>
                        <p v-else class="folder-empty">{{ taskSearch ? t('task.noMatchingFolders') : t('task.noFolders') }}</p>
                    </section>
                <n-collapse v-if="groups.length" class="task-collapse status-collapse" :default-expanded-names="defaultOpenGroups">
                    <n-collapse-item v-for="group in groups" :key="group.key" :name="group.key">
                        <template #header>
                            <div class="task-group-header">
                                <span class="task-group-label">
                                    <span class="group-dot" :data-group="group.key"></span>
                                    {{ group.label }}
                                </span>
                                <n-tag size="small" :type="group.tone" round>{{ group.items.length }}</n-tag>
                            </div>
                        </template>
                        <div class="task-group-body">
                            <TaskSidebarItem
                                v-for="task in group.items"
                                :key="task.id"
                                :task-id="task.id"
                                :title="taskDisplayTitle(task)"
                                :summary="taskDisplaySummary(task)"
                                :status="task.status"
                                :updated="relativeTime(task.updated_at || task.created_at)"
                                :selected="current?.id === task.id"
                                @select="select(task)"
                            />
                        </div>
                    </n-collapse-item>
                </n-collapse>
                <div v-else class="sidebar-empty">
                    <n-empty :description="tasks.length ? t('task.noMatchingTasks') : t('task.noTasks')" />
                    <n-button v-if="!tasks.length" type="primary" secondary @click="openCreateTask">{{ t('task.createFirst') }}</n-button>
                </div>
                </div>
            </aside>

            <section v-if="current" ref="detailPanel" class="task-detail">
                <button class="mobile-back" type="button" @click="backToList">
                    <n-icon><ArrowBackOutline /></n-icon>
                    {{ t('task.backToList') }}
                </button>

                <header class="task-detail-head">
                    <div class="task-status-line">
                        <span class="detail-status-tag" :data-status="current.status">{{ taskStatusLabel(current.status) }}</span>
                        <span>{{ current.task_key?.slice(-10) }}</span>
                    </div>
                    <h1>{{ currentTitle }}</h1>
                    <p>{{ currentSummary }}</p>
                    <div class="task-time-row">
                        <span>{{ t('task.createdAt', { time: formatTime(current.created_at) }) }}</span>
                        <span>{{ t('task.lastReportedAt', { time: formatTime(current.last_reported_at) }) }}</span>
                    </div>
                </header>

                <section v-if="current.status === 'PENDING_CONFIRMATION'" class="confirmation-callout" data-status="PENDING_CONFIRMATION">
                    <div class="callout-icon"><n-icon size="22"><CheckmarkCircleOutline /></n-icon></div>
                    <div class="callout-copy">
                        <strong>{{ t('task.awaitingReview') }}</strong>
                        <span>{{ t('task.awaitingReviewDescription') }}</span>
                    </div>
                    <div v-if="canConfirmTask" class="callout-actions">
                        <button class="sendback-link" type="button" @click="openReject">
                            <n-icon><ArrowUndoOutline /></n-icon>
                            {{ t('task.rejectAcceptance') }}
                        </button>
                        <n-popconfirm @update:show="(show: boolean) => { if (show) confirmingTaskId = current.id }" @positive-click="confirmDone">
                            <template #trigger><n-button type="primary" :loading="confirming">{{ t('task.confirmDone') }}</n-button></template>
                            {{ t('task.confirmWarning') }}
                        </n-popconfirm>
                    </div>
                </section>

                <section v-if="current.status === 'BLOCKED'" class="confirmation-callout blocked-callout" data-status="BLOCKED">
                    <div class="callout-icon"><n-icon size="22"><InformationCircleOutline /></n-icon></div>
                    <div class="callout-copy">
                        <strong>{{ t('task.blocked') }}</strong>
                        <span>{{ t('task.blockedDescription') }}</span>
                    </div>
                </section>

                <section v-if="current.status === 'NEED_USER_ACTION'" class="confirmation-callout user-action-callout" data-status="NEED_USER_ACTION">
                    <div class="callout-icon"><n-icon size="22"><DesktopOutline /></n-icon></div>
                    <div class="callout-copy">
                        <strong>{{ t('task.needUserAction') }}</strong>
                        <span>{{ t('task.needUserActionDescription') }}</span>
                        <b v-if="latestUserAction" class="user-action-summary">{{ eventSummary(latestUserAction) }}</b>
                        <span v-if="latestUserAction && eventDetail(latestUserAction)" class="user-action-detail">
                            {{ eventDetail(latestUserAction) }}
                        </span>
                    </div>
                </section>

                <section v-if="current.status === 'FAILED'" class="confirmation-callout failure-callout" data-status="FAILED">
                    <div class="callout-icon"><n-icon size="22"><InformationCircleOutline /></n-icon></div>
                    <div class="callout-copy">
                        <strong>{{ t('task.failedOpen') }}</strong>
                        <span>{{ t('task.failedOpenDescription') }}</span>
                    </div>
                </section>

                <div class="task-action-bar">
                    <div class="task-actions-primary">
                        <n-button secondary @click="messageTask = { id: current.id, title: currentTitle, status: current.status }">
                            <template #icon><n-icon><ChatbubbleEllipsesOutline /></n-icon></template>
                            {{ t('task.agentMessages') }}
                        </n-button>
                        <n-button secondary :disabled="!foldersLoaded || foldersError" @click="openTaskFolders">
                            <template #icon><n-icon><FolderOpenOutline /></n-icon></template>
                            {{ t('task.organizeFolders') }}
                        </n-button>
                        <n-button v-if="canChangeCurrent && canDownloadPackage" secondary @click="packageModal = true">
                            <template #icon><n-icon><CloudDownloadOutline /></n-icon></template>
                            {{ t('task.getPackage') }}
                        </n-button>
                        <n-button v-if="canChangeCurrent && canUpdateTask" secondary @click="openEditTask">
                            <template #icon><n-icon><CreateOutline /></n-icon></template>
                            {{ t('task.editInfo') }}
                        </n-button>
                        <n-button v-if="canChangeCurrent && canUpdateTask" secondary type="warning" @click="openCredentialReset">
                            <template #icon><n-icon><KeyOutline /></n-icon></template>
                            {{ t('task.resetCredentials') }}
                        </n-button>
                        <n-tooltip v-if="canChangeCurrent && canConfigureNotifications" :disabled="canUseEmailNotifications">
                            <template #trigger>
                                <label class="mail-toggle">
                                    <n-icon><MailOutline /></n-icon>
                                    <span>{{ t('task.mailNotifications') }}</span>
                                    <n-switch
                                        :value="current.email_notifications_enabled"
                                        :disabled="!canUseEmailNotifications || taskMailSaving"
                                        size="small"
                                        @update:value="updateTaskMail"
                                    />
                                </label>
                            </template>
                            {{ emailNotificationLockReason }}
                        </n-tooltip>
                    </div>
                    <n-popconfirm v-if="canChangeCurrent && canCancelTask" @update:show="(show: boolean) => { if (show) cancellingTaskId = current.id }" @positive-click="cancelTask">
                        <template #trigger><n-button quaternary type="error" :loading="cancelling">{{ t('task.cancelTask') }}</n-button></template>
                        {{ t('task.cancelWarning') }}
                    </n-popconfirm>
                </div>

                <div class="timeline-head">
                    <div>
                        <span class="section-kicker">{{ t('task.progress') }}</span>
                        <h2>{{ t('task.timeline') }}</h2>
                    </div>
                    <div class="timeline-tools">
                        <span>{{ t('task.progressCount', { count: currentEvents.length }) }}</span>
                        <span>{{ t('task.lastStatusCheckedAt', {
                            time: formatTime(current.last_status_checked_at, t('task.neverStatusChecked'))
                        }) }}</span>
                        <n-button text size="small" @click="load()">
                            <template #icon><n-icon><RefreshOutline /></n-icon></template>
                            {{ t('common.refresh') }}
                        </n-button>
                    </div>
                </div>

                <button v-if="newProgress" class="new-progress-button" type="button" @click="showNewestProgress">
                    <n-icon><PulseOutline /></n-icon>
                    {{ t('task.newProgress') }}
                </button>

                <div v-if="currentEvents.length" class="timeline">
                    <article v-for="event in currentEvents" :key="event.id" class="timeline-event" :data-event="event.event_type">
                        <span class="timeline-marker" :data-event="event.event_type"></span>
                        <div class="event-card">
                            <div class="event-head">
                                <span class="event-status-tag" :data-event="event.event_type">
                                    {{ taskEventLabel(event.event_type) }}
                                </span>
                                <time>{{ formatTime(event.created_at) }}</time>
                            </div>
                            <strong class="event-summary">{{ eventSummary(event) }}</strong>
                            <p v-if="eventDetail(event)" class="event-detail">{{ eventDetail(event) }}</p>
                        </div>
                    </article>
                </div>
                <n-empty v-else class="timeline-empty" :description="t('task.noAgentProgress')" />
            </section>

            <section v-else class="task-detail task-detail-empty">
                <n-empty :description="t('task.selectForProgress')">
                    <template v-if="canCreateTask" #extra><n-button type="primary" @click="openCreateTask">{{ t('task.newTask') }}</n-button></template>
                </n-empty>
            </section>
        </div>

        <n-modal :show="membershipTask !== null" :mask-closable="!savingMembership" :close-on-esc="!savingMembership" @update:show="(show: boolean) => { if (!show && !savingMembership) membershipTask = null }">
            <div class="dialog-card dialog-compact folder-membership-dialog" role="dialog" aria-modal="true" :aria-label="t('task.organizeFolders')">
                <div class="dialog-head">
                    <h2>{{ t('task.organizeFolders') }}</h2>
                    <button class="icon-button" type="button" :disabled="savingMembership" :aria-label="t('common.close')" :title="t('common.close')" @click="membershipTask = null">
                        <n-icon><CloseOutline /></n-icon>
                    </button>
                </div>
                <p class="folder-task-title">{{ taskDisplayTitle(membershipTask) }}</p>
                <n-checkbox-group v-if="folders.length" v-model:value="selectedFolderIds" class="folder-picker" :disabled="savingMembership">
                    <n-checkbox v-for="folder in folders" :key="folder.id" :value="folder.id" :label="folder.name" />
                </n-checkbox-group>
                <p v-else class="folder-empty">{{ t('task.noFolders') }}</p>
                <n-button text :disabled="savingMembership" @click="openFolder()">
                    <template #icon><n-icon><AddOutline /></n-icon></template>
                    {{ t('task.newFolder') }}
                </n-button>
                <div class="dialog-actions">
                    <n-button :disabled="savingMembership" @click="membershipTask = null">{{ t('common.cancel') }}</n-button>
                    <n-button type="primary" :loading="savingMembership" :disabled="foldersError" @click="saveTaskFolders">{{ t('common.save') }}</n-button>
                </div>
            </div>
        </n-modal>

        <TaskAgentMessages v-if="messageTarget" :task="messageTarget" :can-write="canUpdateTask" :revision="messageRevision" @close="messageTask = null" />

        <n-modal v-model:show="folderModal" :mask-closable="!savingFolder" :close-on-esc="!savingFolder">
            <div class="dialog-card dialog-compact folder-editor-dialog" role="dialog" aria-modal="true" :aria-label="editingFolderId === null ? t('task.newFolder') : t('task.renameFolder')">
                <div class="dialog-head">
                    <h2>{{ editingFolderId === null ? t('task.newFolder') : t('task.renameFolder') }}</h2>
                    <button class="icon-button" type="button" :disabled="savingFolder" :aria-label="t('common.close')" :title="t('common.close')" @click="folderModal = false">
                        <n-icon><CloseOutline /></n-icon>
                    </button>
                </div>
                <n-form ref="folderFormRef" :model="folderForm" :rules="folderRules" :disabled="savingFolder" label-placement="top" @submit.prevent="saveFolder">
                    <n-form-item path="name" :label="t('task.folderName')">
                        <n-input v-model:value="folderForm.name" :disabled="savingFolder" :placeholder="t('task.folderName')" autofocus />
                    </n-form-item>
                    <div class="dialog-actions">
                        <n-button :disabled="savingFolder" @click="folderModal = false">{{ t('common.cancel') }}</n-button>
                        <n-button attr-type="submit" type="primary" :loading="savingFolder">{{ t('common.save') }}</n-button>
                    </div>
                </n-form>
            </div>
        </n-modal>

        <n-modal :show="deletingFolder !== null" :mask-closable="!deletingFolderBusy" :close-on-esc="!deletingFolderBusy" @update:show="(show: boolean) => { if (!show && !deletingFolderBusy) deletingFolder = null }">
            <div class="dialog-card dialog-compact folder-delete-dialog" role="dialog" aria-modal="true" :aria-label="t('task.deleteFolder')">
                <div class="dialog-head"><h2>{{ t('task.deleteFolder') }}</h2></div>
                <p class="dialog-description">{{ t('task.deleteFolderWarning', { name: deletingFolder?.name || '' }) }}</p>
                <div class="dialog-actions">
                    <n-button :disabled="deletingFolderBusy" @click="deletingFolder = null">{{ t('common.cancel') }}</n-button>
                    <n-button type="error" :loading="deletingFolderBusy" @click="deleteFolder">{{ t('common.delete') }}</n-button>
                </div>
            </div>
        </n-modal>

        <n-modal v-model:show="rejectModal" :mask-closable="!rejecting" :close-on-esc="!rejecting">
            <div class="dialog-card dialog-compact" role="dialog" aria-modal="true" :aria-label="t('task.rejectAcceptance')">
                <div class="dialog-head">
                    <div>
                        <span class="section-kicker">{{ t('task.rejectKicker') }}</span>
                        <h2>{{ t('task.rejectAcceptance') }}</h2>
                    </div>
                    <button class="icon-button" type="button" :disabled="rejecting" :aria-label="t('common.close')" :title="t('common.close')" @click="rejectModal = false">
                        <n-icon><CloseOutline /></n-icon>
                    </button>
                </div>
                <p class="dialog-note">{{ t('task.rejectDescription') }}</p>
                <n-form ref="rejectFormRef" :model="rejectFormModel" :rules="rejectRules" :disabled="rejecting" label-placement="top" @submit.prevent="rejectAcceptance">
                    <n-form-item path="reason" :label="t('task.rejectReasonLabel')">
                        <n-input
                            v-model:value="rejectReason"
                            type="textarea"
                            :autosize="{ minRows: 3, maxRows: 6 }"
                            :maxlength="2000"
                            show-count
                            :placeholder="t('task.rejectReasonPlaceholder')"
                        />
                    </n-form-item>
                    <div class="dialog-actions">
                        <n-button :disabled="rejecting" @click="rejectModal = false">{{ t('common.cancel') }}</n-button>
                        <n-button attr-type="submit" :color="'#4b5f68'" :loading="rejecting">
                            <template #icon><n-icon><ArrowUndoOutline /></n-icon></template>
                            {{ t('task.rejectSubmit') }}
                        </n-button>
                    </div>
                </n-form>
            </div>
        </n-modal>

        <n-modal v-model:show="createModal" :mask-closable="!creating" :close-on-esc="!creating">
            <div class="dialog-card dialog-compact" role="dialog" aria-modal="true" :aria-label="t('task.newTask')">
                <div class="dialog-head">
                    <div>
                        <span class="section-kicker">{{ t('task.newTaskKicker') }}</span>
                        <h2>{{ t('task.newTask') }}</h2>
                    </div>
                    <button class="icon-button" type="button" :disabled="creating" :aria-label="t('common.close')" :title="t('common.close')" @click="createModal = false">
                        <n-icon><CloseOutline /></n-icon>
                    </button>
                </div>
                <n-form ref="createFormRef" :model="newTask" :rules="taskRules" :disabled="creating" label-placement="top" @submit.prevent="createTask">
                    <n-form-item path="title" :label="t('task.titleOptional')">
                        <n-input v-model:value="newTask.title" :placeholder="t('task.titleExample')" autofocus />
                    </n-form-item>
                    <n-form-item path="summary" :label="t('task.summaryOptional')">
                        <n-input v-model:value="newTask.summary" type="textarea" :autosize="{ minRows: 3, maxRows: 6 }" :placeholder="t('task.summaryExample')" />
                    </n-form-item>
                    <n-tooltip v-if="canConfigureNotifications" :disabled="canUseEmailNotifications">
                        <template #trigger>
                            <label class="setting-row">
                                <span>
                                    <strong>{{ t('task.mailNotifications') }}</strong>
                                    <small>{{ t('task.mailDescription') }}</small>
                                </span>
                                <n-switch v-model:value="newTask.email_notifications_enabled" :disabled="!canUseEmailNotifications" />
                            </label>
                        </template>
                        {{ emailNotificationLockReason }}
                    </n-tooltip>
                    <div class="dialog-actions">
                        <n-button :disabled="creating" @click="createModal = false">{{ t('common.cancel') }}</n-button>
                        <n-button attr-type="submit" type="primary" :loading="creating">
                            <template #icon><n-icon><AddOutline /></n-icon></template>
                            {{ t('task.createTask') }}
                        </n-button>
                    </div>
                </n-form>
            </div>
        </n-modal>

        <n-modal v-model:show="editModal" :mask-closable="!savingTask" :close-on-esc="!savingTask">
            <div class="dialog-card dialog-compact task-edit-dialog" role="dialog" aria-modal="true" :aria-label="t('task.editTask')">
                <div class="dialog-head">
                    <div>
                        <span class="section-kicker">{{ t('task.detailsKicker') }}</span>
                        <h2>{{ t('task.editTask') }}</h2>
                    </div>
                    <button class="icon-button" type="button" :disabled="savingTask" :aria-label="t('common.close')" :title="t('common.close')" @click="editModal = false">
                        <n-icon><CloseOutline /></n-icon>
                    </button>
                </div>
                <n-form ref="editFormRef" :model="taskForm" :rules="taskRules" :disabled="savingTask" label-placement="top" @submit.prevent="saveTaskInfo">
                    <n-form-item path="title" :label="t('task.title')">
                        <n-input v-model:value="taskForm.title" :placeholder="t('task.title')" />
                    </n-form-item>
                    <n-form-item path="summary" :label="t('task.summary')">
                        <n-input v-model:value="taskForm.summary" type="textarea" :autosize="{ minRows: 3, maxRows: 7 }" :placeholder="t('task.summary')" />
                    </n-form-item>
                    <div class="dialog-actions">
                        <n-button :disabled="savingTask" @click="editModal = false">{{ t('common.cancel') }}</n-button>
                        <n-button attr-type="submit" type="primary" :loading="savingTask">{{ t('common.save') }}</n-button>
                    </div>
                </n-form>
            </div>
        </n-modal>

        <n-modal v-model:show="credentialResetModal" :mask-closable="!credentialResetLoading" :close-on-esc="!credentialResetLoading">
            <div class="dialog-card dialog-compact" role="dialog" aria-modal="true" :aria-label="t('task.credentialResetTitle')">
                <div class="dialog-head">
                    <div>
                        <span class="section-kicker">{{ t('task.credentialResetKicker') }}</span>
                        <h2>{{ t('task.credentialResetTitle') }}</h2>
                    </div>
                    <button
                        class="icon-button"
                        type="button"
                        :disabled="credentialResetLoading"
                        :aria-label="t('common.close')"
                        :title="t('common.close')"
                        @click="credentialResetModal = false"
                    >
                        <n-icon><CloseOutline /></n-icon>
                    </button>
                </div>
                <p class="dialog-description">{{ t('task.credentialResetDescription') }}</p>
                <n-alert type="warning" :show-icon="true">
                    <ul class="credential-reset-effects">
                        <li>{{ t('task.credentialResetPackages') }}</li>
                        <li>{{ t('task.credentialResetHistory') }}</li>
                        <li>{{ t('task.credentialResetReplacement') }}</li>
                    </ul>
                </n-alert>
                <n-checkbox v-model:checked="credentialResetAcknowledged" :disabled="credentialResetLoading" class="credential-reset-check">
                    {{ t('task.credentialResetAcknowledge') }}
                </n-checkbox>
                <div class="dialog-actions">
                    <n-button :disabled="credentialResetLoading" @click="credentialResetModal = false">{{ t('common.cancel') }}</n-button>
                    <n-button
                        type="error"
                        :disabled="!credentialResetAcknowledged"
                        :loading="credentialResetLoading"
                        @click="resetTaskCredentials"
                    >
                        {{ t('task.credentialResetConfirm') }}
                    </n-button>
                </div>
            </div>
        </n-modal>

        <n-modal v-model:show="packageModal">
            <div class="dialog-card package-dialog" role="dialog" aria-modal="true" :aria-label="t('task.getPackage')">
                <div class="dialog-head">
                    <div>
                        <span class="section-kicker">{{ t('task.packageKicker') }}</span>
                        <h2>{{ t('task.getPackage') }}</h2>
                    </div>
                    <button class="icon-button" type="button" :aria-label="t('common.close')" :title="t('common.close')" @click="packageModal = false">
                        <n-icon><CloseOutline /></n-icon>
                    </button>
                </div>
                <div class="package-options">
                    <article class="package-option">
                        <div class="platform-badge">Linux</div>
                        <div class="package-option-copy">
                            <strong>{{ t('task.linuxPackage') }}</strong>
                            <span>{{ t('task.linuxPackageDescription') }}</span>
                        </div>
                        <div class="package-option-actions">
                            <n-button type="primary" secondary :loading="downloadingPlatform === 'linux'" @click="downloadPackage('linux')">
                                <template #icon><n-icon><CloudDownloadOutline /></n-icon></template>
                                {{ t('task.directDownload') }}
                            </n-button>
                            <n-button secondary :loading="linkLoading === 'linux'" @click="requestPackageLink('linux')">
                                <template #icon><n-icon><TerminalOutline /></n-icon></template>
                                {{ t('task.linkAndCommand') }}
                            </n-button>
                        </div>
                    </article>
                    <article class="package-option">
                        <div class="platform-badge windows">Windows</div>
                        <div class="package-option-copy">
                            <strong>{{ t('task.windowsPackage') }}</strong>
                            <span>{{ t('task.windowsPackageDescription') }}</span>
                        </div>
                        <div class="package-option-actions">
                            <n-button type="primary" secondary :loading="downloadingPlatform === 'windows'" @click="downloadPackage('windows')">
                                <template #icon><n-icon><CloudDownloadOutline /></n-icon></template>
                                {{ t('task.directDownload') }}
                            </n-button>
                            <n-button secondary :loading="linkLoading === 'windows'" @click="requestPackageLink('windows')">
                                <template #icon><n-icon><TerminalOutline /></n-icon></template>
                                {{ t('task.linkAndCommand') }}
                            </n-button>
                        </div>
                    </article>
                </div>
                <div class="package-help">
                    <n-icon size="20"><InformationCircleOutline /></n-icon>
                    <p>{{ t('task.packageHelpBefore') }}{{ t('task.packageHelpInstruction') }}</p>
                </div>
            </div>
        </n-modal>

        <n-modal v-model:show="packageLinkModal">
            <div class="dialog-card link-dialog" role="dialog" aria-modal="true" :aria-label="t('task.linkDialogTitle', { platform: platformLabel(packageLinkInfo?.platform || 'linux') })">
                <div class="dialog-head">
                    <div>
                        <span class="section-kicker">{{ t('task.remoteSetup') }}</span>
                        <h2>{{ t('task.linkDialogTitle', { platform: platformLabel(packageLinkInfo?.platform || 'linux') }) }}</h2>
                    </div>
                    <button class="icon-button" type="button" :aria-label="t('common.close')" :title="t('common.close')" @click="packageLinkModal = false">
                        <n-icon><CloseOutline /></n-icon>
                    </button>
                </div>
                <p class="dialog-description">
                    {{ t('task.linkDialogDescription') }}
                </p>
                <div class="copy-panel">
                    <div class="copy-panel-head">
                        <label>{{ t('task.downloadLink') }}</label>
                        <n-button size="small" secondary @click="copyValue(packageLinkInfo?.url || '', t('common.linkCopied'))">{{ t('task.copyLink') }}</n-button>
                    </div>
                    <code>{{ packageLinkInfo?.url }}</code>
                </div>
                <div class="copy-panel">
                    <div class="copy-panel-head">
                        <label>{{ t('task.extractCommand') }}</label>
                        <n-button size="small" secondary @click="copyValue(packageLinkInfo?.command || '', t('common.commandCopied'))">{{ t('task.copyCommand') }}</n-button>
                    </div>
                    <pre class="command-box">{{ packageLinkInfo?.command }}</pre>
                </div>
                <div class="dialog-actions dialog-actions-split">
                    <span>{{ t('task.availableUntil', { time: formatTime(packageLinkInfo?.expires_at) }) }}</span>
                    <n-button @click="packageLinkModal = false">{{ t('common.close') }}</n-button>
                </div>
            </div>
        </n-modal>
    </main>
</template>
