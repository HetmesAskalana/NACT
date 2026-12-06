<script setup lang="ts">
import { computed, ref, useAttrs } from 'vue'
import type { FormItemRule } from 'naive-ui'
import { AlertCircleOutline } from '@vicons/ionicons5'
import { firstRuleError } from '../validation'

defineOptions({ inheritAttrs: false })

const props = withDefaults(defineProps<{
    validationRules?: FormItemRule | FormItemRule[]
    validationAttempted?: boolean
    inputProps?: Record<string, unknown>
}>(), {
    validationRules: undefined,
    validationAttempted: false,
    inputProps: () => ({})
})
const value = defineModel<string>('value', { default: '' })
const attrs = useAttrs()
const touched = ref(false)
const validationMessage = computed(() => touched.value || props.validationAttempted
    ? firstRuleError(props.validationRules, value.value)
    : '')
const mergedInputProps = computed(() => ({
    ...props.inputProps,
    'aria-invalid': validationMessage.value ? 'true' : undefined
}))
</script>

<template>
    <n-input
        v-bind="attrs"
        v-model:value="value"
        :input-props="mergedInputProps"
        :status="validationMessage ? 'error' : undefined"
        @blur="touched = true"
    >
        <template #suffix>
            <span class="account-field-warning-space">
                <n-tooltip v-if="validationMessage" placement="top" :show-arrow="true">
                    <template #trigger>
                        <button
                            class="account-field-warning"
                            type="button"
                            :aria-label="validationMessage"
                            @mousedown.prevent
                        >
                            <n-icon size="18"><AlertCircleOutline /></n-icon>
                        </button>
                    </template>
                    {{ validationMessage }}
                </n-tooltip>
            </span>
        </template>
    </n-input>
</template>
