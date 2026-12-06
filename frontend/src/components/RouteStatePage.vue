<script setup lang="ts">
import { NButton } from 'naive-ui'

defineProps<{
    code: string
    titleId: string
    title: string
    description: string
    actionLabel: string
}>()
defineEmits<{ action: [] }>()
</script>

<template>
    <main class="route-state" :aria-labelledby="titleId">
        <section>
            <p class="route-state-code">{{ code }}</p>
            <h1 :id="titleId">{{ title }}</h1>
            <p>{{ description }}</p>
            <NButton type="primary" @click="$emit('action')">{{ actionLabel }}</NButton>
        </section>
    </main>
</template>

<style scoped>
.route-state {
    flex: 1;
    min-height: 0;
    display: grid;
    place-items: safe center;
    padding: 24px;
    overflow: auto;
    overscroll-behavior: contain;
    text-align: center;
}

.route-state section {
    width: min(100%, 440px);
    min-width: 0;
    overflow-wrap: anywhere;
}

.route-state-code {
    margin: 0 0 8px;
    color: var(--accent-strong);
    font-size: 14px;
    font-weight: 700;
}

h1 {
    margin: 0;
    font-size: 28px;
}

section > p:not(.route-state-code) {
    margin: 12px 0 24px;
    color: var(--muted);
}
</style>
