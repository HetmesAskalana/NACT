<script setup lang="ts">
import { computed } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from '../i18n'
import RouteStatePage from '../components/RouteStatePage.vue'

const route = useRoute()
const router = useRouter()
const { t } = useI18n()

const retryDestination = computed(() => {
    const requested = Array.isArray(route.query.next) ? route.query.next[0] : route.query.next
    return typeof requested === 'string'
        && requested.startsWith('/')
        && !requested.startsWith('//')
        && !requested.startsWith('/service-unavailable')
        ? requested
        : '/tasks'
})

function retry() {
    void router.replace(retryDestination.value)
}
</script>

<template>
    <RouteStatePage code="503" title-id="service-unavailable-title" :title="t('error.serviceUnavailableTitle')" :description="t('error.serviceUnavailableDescription')" :action-label="t('common.retry')" @action="retry" />
</template>
