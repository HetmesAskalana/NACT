<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, useAttrs, useId } from 'vue'
import type { FormItemRule } from 'naive-ui'
import { NPopover } from 'naive-ui'
import { AlertCircleOutline, CheckmarkCircleOutline } from '@vicons/ionicons5'
import AccountValidationInput from './AccountValidationInput.vue'
import { useI18n } from '../i18n'
import { passwordRequirementState } from '../validation'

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
const { t } = useI18n()
const field = ref<HTMLElement | null>(null)
const requirementsVisible = ref(false)
const requirementsWidth = ref<number>()
const requirementsId = `password-requirements-${useId()}`
let fieldResizeObserver: ResizeObserver | null = null
const requirements = computed(() => {
    const state = passwordRequirementState(value.value)
    return [
        { key: 'length', met: state.length, label: t('passwordRequirements.length') },
        { key: 'number', met: state.number, label: t('passwordRequirements.number') },
        { key: 'letter', met: state.letter, label: t('passwordRequirements.letter') },
        { key: 'characters', met: state.characters, label: t('passwordRequirements.characters') }
    ]
})
const mergedInputProps = computed(() => {
    const describedBy = [props.inputProps['aria-describedby'], requirementsId]
        .filter(Boolean)
        .join(' ')
    return {
        ...props.inputProps,
        'aria-describedby': describedBy
    }
})

function closeAfterFocusLeaves(event: FocusEvent) {
    const next = event.relatedTarget
    if (next instanceof Node && field.value?.contains(next)) return
    requirementsVisible.value = false
}

function syncRequirementsWidth() {
    requirementsWidth.value = field.value?.getBoundingClientRect().width
}

function openRequirements() {
    syncRequirementsWidth()
    requirementsVisible.value = true
}

onMounted(() => {
    if (!field.value) return
    if (typeof ResizeObserver === 'undefined') {
        syncRequirementsWidth()
        return
    }
    fieldResizeObserver = new ResizeObserver(syncRequirementsWidth)
    fieldResizeObserver.observe(field.value)
    syncRequirementsWidth()
})

onBeforeUnmount(() => fieldResizeObserver?.disconnect())
</script>

<template>
    <NPopover
        trigger="manual"
        placement="bottom-start"
        :show="requirementsVisible"
        :show-arrow="true"
        :flip="false"
        :width="requirementsWidth"
        :max-width="480"
        :z-index="3000"
        :content-style="{ padding: '0' }"
    >
        <template #trigger>
            <div
                ref="field"
                class="password-requirements-field"
                @focusin="openRequirements"
                @focusout="closeAfterFocusLeaves"
                @pointerdown="openRequirements"
            >
                <AccountValidationInput
                    v-bind="attrs"
                    v-model:value="value"
                    :validation-rules="validationRules"
                    :validation-attempted="validationAttempted"
                    :input-props="mergedInputProps"
                />
            </div>
        </template>
        <section
            :id="requirementsId"
            class="password-requirements-popover"
            :aria-label="t('passwordRequirements.title')"
            aria-live="polite"
        >
            <strong>{{ t('passwordRequirements.title') }}</strong>
            <ul>
                <li
                    v-for="requirement in requirements"
                    :key="requirement.key"
                    :class="requirement.met ? 'met' : 'unmet'"
                    :data-requirement="requirement.key"
                    :data-met="requirement.met"
                >
                    <n-icon aria-hidden="true">
                        <CheckmarkCircleOutline v-if="requirement.met" />
                        <AlertCircleOutline v-else />
                    </n-icon>
                    <span>{{ requirement.label }}</span>
                </li>
            </ul>
        </section>
    </NPopover>
</template>
