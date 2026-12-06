import type { FormInst, FormItemRule, FormRules } from 'naive-ui'
import type { Ref } from 'vue'
import type { MessageKey } from '../i18n'

export const limits = {
    principal: 255,
    username: 64,
    email: 255,
    displayName: 128,
    passwordUtf8Bytes: 72,
    taskTitle: 255,
    taskSummary: 10000,
    taskReason: 2000,
    roleCode: 64,
    roleName: 128,
    roleDescription: 512,
    smtpText: 255,
    smtpPassword: 1024,
    smtpSubject: 255,
    smtpBody: 10000,
    passkeyNote: 128
} as const

const usernamePattern = /^[A-Za-z0-9_-]{3,64}$/
const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/
const roleCodePattern = /^[A-Z][A-Z0-9_]{2,63}$/
const passwordVisibleAsciiPattern = /^[\x21-\x7e]+$/
const passwordLetterPattern = /[A-Za-z]/
const passwordNumberPattern = /[0-9]/

export function utf8ByteLength(value: string) {
    return new TextEncoder().encode(value).length
}

export function hasControl(value: string) {
    return Array.from(value).some((character) => {
        const code = character.codePointAt(0) || 0
        return code <= 0x1f || (code >= 0x7f && code <= 0x9f)
    })
}

export function validPrincipal(value: unknown) {
    const text = String(value || '').trim()
    if (!text || text.length > limits.principal || hasControl(text)) return false
    return validUsername(text) || validEmail(text)
}

export function validUsername(value: unknown) {
    return usernamePattern.test(String(value || '').trim())
}

export function validEmail(value: unknown) {
    const text = String(value || '').trim()
    return text.length <= limits.email && !hasControl(text) && emailPattern.test(text)
}

export function validMailbox(value: unknown) {
    const text = String(value || '').trim()
    if (!text || text.length > limits.email || hasControl(text)) return false
    if (validEmail(text)) return true
    const mailbox = text.match(/^(?:"(?:[^"\\]|\\.)+"|[^<>,"]+)\s*<([^<>]+)>$/u)
    return Boolean(mailbox && validEmail(mailbox[1]))
}

export function validOptionalMailbox(value: unknown) {
    const text = String(value || '').trim()
    return text.length === 0 || validMailbox(text)
}

export function validDisplayName(value: unknown) {
    const text = String(value || '').trim()
    return text.length <= limits.displayName && !hasControl(text)
}

export function validPassword(value: unknown) {
    return Object.values(passwordRequirementState(value)).every(Boolean)
}

export function passwordRequirementState(value: unknown) {
    const text = String(value || '')
    return {
        length: text.length >= 8 && text.length <= limits.passwordUtf8Bytes,
        number: passwordNumberPattern.test(text),
        letter: passwordLetterPattern.test(text),
        characters: passwordVisibleAsciiPattern.test(text)
    }
}

export function validOptionalPassword(value: unknown) {
    const text = String(value || '')
    return text.length === 0 || utf8ByteLength(text) <= limits.passwordUtf8Bytes
}

export function validOptionalText(value: unknown, max: number, allowLineBreaks = true) {
    const text = String(value || '').trim()
    if (text.length > max) return false
    if (allowLineBreaks) {
        return !Array.from(text).some((character) => {
            if (character === '\n' || character === '\r' || character === '\t') return false
            return hasControl(character)
        })
    }
    return !hasControl(text)
}

export function validRoleCode(value: unknown) {
    return roleCodePattern.test(String(value || '').trim())
}

export function validPort(value: unknown) {
    return Number.isInteger(value) && Number(value) >= 1 && Number(value) <= 65535
}

export function requiredRule(message: string): FormItemRule {
    return { required: true, message, trigger: ['input', 'blur'] }
}

export function predicateRule(
    predicate: (value: unknown) => boolean,
    message: string,
    trigger: FormItemRule['trigger'] = ['input', 'blur']
): FormItemRule {
    return {
        trigger,
        validator: (_rule, value) => predicate(value),
        message
    }
}

export function matchingRule(source: () => unknown, message: string): FormItemRule {
    return predicateRule((value) => String(value || '') === String(source() || ''), message)
}

export function firstRuleError(
    rules: FormItemRule | FormItemRule[] | undefined,
    value: unknown
) {
    const candidates = Array.isArray(rules) ? rules : rules ? [rules] : []
    for (const rule of candidates) {
        const message = typeof rule.message === 'string' ? rule.message : ''
        if (rule.required && (value === null || value === undefined || String(value).length === 0)) {
            return message
        }
        if (!rule.validator) continue
        const validator = rule.validator as unknown as (
            candidateRule: FormItemRule,
            candidateValue: unknown
        ) => boolean | Error | undefined
        const result = validator(rule, value)
        if (result === false) return message
        if (result instanceof Error) return result.message || message
    }
    return ''
}

export async function validateForm(form: Ref<FormInst | null>) {
    if (!form.value) return false
    try {
        await form.value.validate()
        return true
    } catch {
        return false
    }
}

export type Translate = (key: MessageKey, params?: Record<string, string | number>) => string

export function accountRules(t: Translate) {
    return {
        principal: [
            requiredRule(t('validation.principalRequired')),
            predicateRule(validPrincipal, t('validation.principalInvalid'))
        ],
        username: [
            requiredRule(t('validation.usernameRequired')),
            predicateRule(validUsername, t('validation.usernameInvalid'))
        ],
        email: [
            requiredRule(t('validation.emailRequired')),
            predicateRule(validEmail, t('validation.emailInvalid'))
        ],
        displayName: [
            predicateRule(validDisplayName, t('validation.displayNameInvalid'))
        ],
        password: [
            requiredRule(t('validation.passwordRequired')),
            predicateRule(validPassword, t('validation.passwordInvalid'))
        ],
        optionalCurrentPassword: [
            requiredRule(t('validation.currentPasswordRequired')),
            predicateRule(validOptionalPassword, t('validation.passwordTooLong'))
        ]
    } satisfies FormRules
}
