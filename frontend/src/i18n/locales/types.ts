import type { NDateLocale, NLocale } from 'naive-ui'

export const labelGroups = [
    'permission',
    'taskStatus',
    'taskEvent',
    'userStatus',
    'certificateStatus',
    'issuerStatus',
    'caMode',
    'pkiWarning',
    'passkeyStatus',
    'passkeyTransport',
    'passkeyBackup',
    'auditAction',
    'auditTarget'
] as const

export type LabelGroup = (typeof labelGroups)[number]

export interface LocaleDefinition {
    code: string
    htmlLang: string
    nativeName: string
    naiveLocale: NLocale
    naiveDateLocale: NDateLocale
    messages: Record<string, string>
    labels: Record<LabelGroup, Record<string, string>>
    apiErrors: Record<string, string>
}
