<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { useMessage, type FormInst, type FormRules } from 'naive-ui'
import { CloseOutline, RefreshOutline } from '@vicons/ionicons5'
import { api } from '../api/http'
import { formatDateTime, useI18n } from '../i18n'
import { predicateRule, validateForm } from '../validation'

const props = defineProps<{
    task: { id: number; title: string; status: string }
    canWrite: boolean
    revision: number
}>()
const emit = defineEmits<{ close: [] }>()
const { t } = useI18n()
const toast = useMessage()
const rows = ref<any[]>([])
const loading = ref(true)
const failed = ref(false)
const busy = ref(false)
const form = ref({ content: '' })
const formRef = ref<FormInst | null>(null)
const openTask = computed(() => !['CONFIRMED_DONE', 'CANCELLED', 'EXPIRED'].includes(props.task.status))
const canSend = computed(() => props.canWrite && openTask.value)
const rules = computed<FormRules>(() => ({
    content: [predicateRule((value) => {
        const text = String(value || '')
        return text.trim().length > 0 && Array.from(text).length <= 2000
            && !/[\p{Cf}\p{Cs}\p{Zl}\p{Zp}]|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/u.test(text)
    }, t('task.messageInvalid'))]
}))
let requestVersion = 0
let disposed = false

async function reload() {
    const version = ++requestVersion
    const id = props.task.id
    loading.value = true
    try {
        const result = await api<{ messages: any[] }>(`/tasks/${id}/agent-messages`)
        if (disposed || version !== requestVersion || id !== props.task.id) return
        rows.value = result.messages
        failed.value = false
    } catch {
        if (!disposed && version === requestVersion) failed.value = true
    } finally {
        if (!disposed && version === requestVersion) loading.value = false
    }
}

async function send() {
    if (busy.value || !canSend.value) return
    if (!await validateForm(formRef) || busy.value || disposed || !canSend.value) return
    const id = props.task.id
    busy.value = true
    try {
        await api(`/tasks/${id}/agent-messages`, { method: 'POST', body: JSON.stringify(form.value) })
        if (disposed) return
        form.value.content = ''
        await nextTick()
        formRef.value?.restoreValidation()
        await reload()
    } catch (error: any) {
        if (!disposed) toast.error(error.message)
    } finally {
        busy.value = false
    }
}

async function cancel(id: number) {
    if (busy.value || !canSend.value) return
    busy.value = true
    try {
        await api(`/tasks/${props.task.id}/agent-messages/${id}`, { method: 'DELETE' })
        if (!disposed) await reload()
    } catch (error: any) {
        if (!disposed) toast.error(error.message)
    } finally {
        busy.value = false
    }
}

function status(row: any) {
    if (row.received_at) return t('task.messageReceived')
    if (row.cancelled_at) return t('task.messageCancelled')
    if (!openTask.value) return t('task.messageClosed')
    return row.offered_at ? t('task.messageOffered') : t('task.messageQueued')
}

watch(() => [props.task.id, props.revision], () => { void reload() }, { immediate: true })
onBeforeUnmount(() => { disposed = true; requestVersion++ })
</script>

<template>
    <n-modal :show="true" :mask-closable="!busy" :close-on-esc="!busy" @update:show="(show: boolean) => { if (!show && !busy) emit('close') }">
        <div class="dialog-card agent-message-dialog" role="dialog" aria-modal="true" :aria-label="t('task.agentMessages')">
            <div class="dialog-head">
                <h2>{{ t('task.agentMessages') }}</h2>
                <button class="icon-button" type="button" :disabled="busy" :title="t('common.close')" :aria-label="t('common.close')" @click="emit('close')">
                    <n-icon><CloseOutline /></n-icon>
                </button>
            </div>
            <p class="agent-message-task">{{ task.title }}</p>
            <n-form v-if="canSend" ref="formRef" :model="form" :rules="rules" :disabled="busy" label-placement="top" @submit.prevent="send">
                <n-form-item path="content" :label="t('task.messageContent')">
                    <div class="agent-message-field">
                        <n-input v-model:value="form.content" type="textarea" :autosize="{ minRows: 3, maxRows: 8 }" :maxlength="2000" show-count :disabled="busy" :placeholder="t('task.messageContent')" :input-props="{ 'aria-describedby': 'agent-message-delivery-note' }" />
                        <p id="agent-message-delivery-note" class="agent-message-note">{{ t('task.messageDeliveryNote') }}</p>
                    </div>
                </n-form-item>
                <div class="agent-message-compose-actions">
                    <n-button type="primary" attr-type="submit" :loading="busy">{{ t('task.queueMessage') }}</n-button>
                </div>
            </n-form>
            <div class="agent-message-history-head">
                <h3>{{ t('task.messageHistory') }}</h3>
                <n-button quaternary circle :loading="loading" :disabled="busy" :title="t('common.refresh')" :aria-label="t('common.refresh')" @click="reload">
                    <template #icon><n-icon><RefreshOutline /></n-icon></template>
                </n-button>
            </div>
            <div v-if="failed" class="agent-message-error" role="alert">
                <span>{{ t('task.messagesLoadFailed') }}</span>
                <n-button text :disabled="busy || loading" @click="reload">{{ t('common.retry') }}</n-button>
            </div>
            <div v-else-if="loading && !rows.length" role="status">{{ t('common.loading') }}</div>
            <p v-else-if="!rows.length" class="agent-message-empty">{{ t('task.noMessages') }}</p>
            <ol v-if="rows.length" class="agent-message-list">
                <li v-for="row in rows" :key="row.id">
                    <div class="agent-message-meta">
                        <span class="agent-message-state" :data-received="Boolean(row.received_at)">{{ status(row) }}</span>
                        <time>{{ formatDateTime(row.received_at || row.created_at) }}</time>
                        <n-button v-if="canSend && !row.offered_at && !row.received_at && !row.cancelled_at" text size="small" :disabled="busy" @click="cancel(row.id)">{{ t('task.cancelMessage') }}</n-button>
                    </div>
                    <p>{{ row.content }}</p>
                </li>
            </ol>
        </div>
    </n-modal>
</template>

<style scoped>
.agent-message-dialog { width: min(640px, calc(100vw - 32px)); min-width: 0; max-height: calc(100dvh - 32px); overflow-y: auto; overscroll-behavior: contain; }
.agent-message-task { overflow-wrap: anywhere; font-weight: 600; }
.agent-message-note, .agent-message-empty { color: var(--text-soft); line-height: 1.6; }
.agent-message-field { width: 100%; min-width: 0; }
.agent-message-note { margin: 8px 0 0; font-size: 12px; }
.agent-message-compose-actions { display: flex; justify-content: flex-end; }
.agent-message-history-head { display: flex; align-items: center; justify-content: space-between; margin-top: 24px; gap: 12px; }
.agent-message-history-head h3 { margin: 0; font-size: 15px; }
.agent-message-list { list-style: none; padding: 0; margin: 12px 0 0; }
.agent-message-list li { border-top: 1px solid var(--border); padding: 16px 0; min-width: 0; }
.agent-message-meta { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 12px; color: var(--text-soft); font-size: 12px; }
.agent-message-state { color: var(--text); font-weight: 600; }
.agent-message-state[data-received='true'] { color: var(--success-strong); }
.agent-message-list li p { white-space: pre-wrap; overflow-wrap: anywhere; margin: 10px 0 0; line-height: 1.65; }
.agent-message-error { display: flex; flex-wrap: wrap; gap: 12px; align-items: center; }
@media (max-width: 600px) { .agent-message-compose-actions .n-button { width: 100%; } }
</style>
