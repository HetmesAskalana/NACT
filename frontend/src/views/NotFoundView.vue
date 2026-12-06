<script setup lang="ts">
import { useRouter } from 'vue-router'
import { useI18n } from '../i18n'
import RouteStatePage from '../components/RouteStatePage.vue'

const router = useRouter()
const { t } = useI18n()
</script>

<template>
    <RouteStatePage code="404" title-id="not-found-title" :title="t('error.notFoundTitle')" :description="t('error.notFoundDescription')" :action-label="t('error.backToTasks')" @action="router.replace('/tasks')" />
</template>
