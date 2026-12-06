<script setup lang="ts">
import { NSpin } from 'naive-ui'
import { useI18n } from '../i18n'

const { t } = useI18n()
</script>

<template>
    <div class="page-load-state" role="status" aria-live="polite">
        <NSpin size="small" aria-hidden="true" />
        <span>{{ t('common.loading') }}</span>
    </div>
</template>

<style scoped>
.page-load-state {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 12px;
    min-height: 180px;
    color: var(--muted);
    font-size: 14px;
}
</style>
