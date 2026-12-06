<script setup lang="ts">
import { AlertCircleOutline, CheckmarkCircleOutline } from '@vicons/ionicons5'
import { NIcon } from 'naive-ui'

defineProps<{ status: 'success' | 'error' }>()
</script>

<template>
    <span class="verification-status-mark" :class="status" aria-hidden="true">
        <slot>
            <NIcon><CheckmarkCircleOutline v-if="status === 'success'" /><AlertCircleOutline v-else /></NIcon>
        </slot>
    </span>
</template>
