<script setup lang="ts">
import LocaleSelector from './LocaleSelector.vue'
import LoginNestField from './LoginNestField.vue'

withDefaults(defineProps<{
    title: string
    description: string
    verification?: boolean
    copyClass?: string
    cardClass?: string | Record<string, boolean>
}>(), {
    verification: false,
    copyClass: '',
    cardClass: ''
})
</script>

<template>
    <main class="login-page" :class="{ 'verification-page': verification }">
        <LoginNestField />
        <div class="login-language"><LocaleSelector /></div>
        <section class="login-copy" :class="[{ 'verification-copy': verification }, copyClass]">
            <h1 class="login-brand" aria-label="NACT">
                <span class="login-brand-word" aria-hidden="true">N<span class="brand-accent">ACT</span></span>
            </h1>
            <h2 :class="{ 'login-subtitle': !verification }">{{ title }}</h2>
            <p>{{ description }}</p>
        </section>
        <section class="login-card" :class="[{ 'verification-card': verification }, cardClass]" :aria-live="verification ? 'polite' : undefined">
            <slot />
        </section>
    </main>
</template>
