<script setup lang="ts">
import { CloseOutline } from '@vicons/ionicons5'
import { taskStatusLabel } from '../i18n/labels'

defineProps<{
    taskId: number
    title: string
    summary: string
    status: string
    updated: string
    selected: boolean
    removeLabel?: string
    removing?: boolean
}>()
defineEmits<{ select: []; remove: [] }>()
</script>

<template>
    <div class="task-entry" :class="{ 'task-entry-removable': removeLabel }">
        <button
            class="task-item"
            :class="{ active: selected }"
            :data-status="status"
            :data-task-id="taskId"
            :aria-pressed="selected"
            type="button"
            @click="$emit('select')"
        >
            <span class="task-item-top">
                <strong :title="title">{{ title }}</strong>
                <span class="task-item-status" :data-status="status">{{ taskStatusLabel(status) }}</span>
            </span>
            <span class="task-item-summary">{{ summary }}</span>
            <span class="task-item-meta">{{ updated }}</span>
        </button>
        <button
            v-if="removeLabel"
            class="icon-button task-entry-remove"
            type="button"
            :title="removeLabel"
            :aria-label="removeLabel"
            :disabled="removing"
            @click="$emit('remove')"
        >
            <n-icon><CloseOutline /></n-icon>
        </button>
    </div>
</template>
