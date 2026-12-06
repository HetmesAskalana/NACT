<script setup lang="ts">
import { LanguageOutline } from '@vicons/ionicons5'
import { useMessage } from 'naive-ui'
import { useI18n, type Locale } from '../i18n'

const { locale, localeOptions, setLocale, t } = useI18n()
const message = useMessage()

function updateLocale(value: Locale) {
    message.destroyAll()
    setLocale(value)
}
</script>

<template>
    <div class="locale-selector" :aria-label="t('language.label')">
        <n-icon aria-hidden="true"><LanguageOutline /></n-icon>
        <n-select
            size="small"
            :value="locale"
            :options="localeOptions"
            :consistent-menu-width="false"
            :aria-label="t('language.label')"
            @update:value="updateLocale"
        />
    </div>
</template>
