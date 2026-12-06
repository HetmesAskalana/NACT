import { defineStore } from 'pinia'
import { advanceSessionRevision, api, currentSessionRevision } from '../api/http'
import { markPasskeyOnboardingShown } from '../browserPreferences'
import { conditionalPasskeyLogin, explicitPasskeyLogin } from '../webauthn'

export const PERMISSIONS = {
    PERM_TASK_CREATE: 'PERM_TASK_CREATE',
    PERM_TASK_VIEW_OWN: 'PERM_TASK_VIEW_OWN',
    PERM_TASK_UPDATE_OWN: 'PERM_TASK_UPDATE_OWN',
    PERM_TASK_CONFIRM_OWN: 'PERM_TASK_CONFIRM_OWN',
    PERM_TASK_CANCEL_OWN: 'PERM_TASK_CANCEL_OWN',
    PERM_TASK_PACKAGE_DOWNLOAD: 'PERM_TASK_PACKAGE_DOWNLOAD',
    PERM_NOTIFICATION_CONFIG_OWN: 'PERM_NOTIFICATION_CONFIG_OWN',
    PERM_USER_VIEW: 'PERM_USER_VIEW',
    PERM_USER_UPDATE_BASIC: 'PERM_USER_UPDATE_BASIC',
    PERM_USER_DISABLE: 'PERM_USER_DISABLE',
    PERM_TASK_VIEW_ALL_ACTIVE: 'PERM_TASK_VIEW_ALL_ACTIVE',
    PERM_TASK_VIEW_ALL: 'PERM_TASK_VIEW_ALL',
    PERM_TASK_ADMIN_CANCEL: 'PERM_TASK_ADMIN_CANCEL',
    PERM_CERT_VIEW_STATUS: 'PERM_CERT_VIEW_STATUS',
    PERM_AUDIT_VIEW: 'PERM_AUDIT_VIEW',
    PERM_ROLE_VIEW: 'PERM_ROLE_VIEW',
    PERM_ROLE_MANAGE: 'PERM_ROLE_MANAGE',
    PERM_ADMIN_GRANT: 'PERM_ADMIN_GRANT',
    PERM_SYSTEM_CONFIG_MANAGE: 'PERM_SYSTEM_CONFIG_MANAGE',
    PERM_CA_CONFIG_VIEW: 'PERM_CA_CONFIG_VIEW',
    PERM_CA_CONFIG_RELOAD: 'PERM_CA_CONFIG_RELOAD'
} as const

export const adminPermissions = [
    PERMISSIONS.PERM_USER_VIEW, PERMISSIONS.PERM_TASK_VIEW_ALL_ACTIVE,
    PERMISSIONS.PERM_TASK_VIEW_ALL, PERMISSIONS.PERM_CERT_VIEW_STATUS,
    PERMISSIONS.PERM_AUDIT_VIEW, PERMISSIONS.PERM_ROLE_VIEW,
    PERMISSIONS.PERM_ROLE_MANAGE, PERMISSIONS.PERM_ADMIN_GRANT
]
export const systemPermissions = [
    PERMISSIONS.PERM_SYSTEM_CONFIG_MANAGE, PERMISSIONS.PERM_CA_CONFIG_VIEW,
    PERMISSIONS.PERM_CA_CONFIG_RELOAD
]

function isSuperUser(user: any) {
    return user?.selfPermissionMask === -1 || user?.self_permission_mask === -1
}

function permissionCodes(user: any) {
    return (user?.permissionCodes || user?.permission_codes || []) as string[]
}

export const useSession = defineStore('session', {
    state: () => ({ user: null as any, loaded: false }),
    getters: {
        authenticated: (s) => !!s.user,
        isSuper: (s) => isSuperUser(s.user),
        permissionCodes: (s) => permissionCodes(s.user),
        homePath: (s) => {
            const has = (codes: string[]) => isSuperUser(s.user) || codes.some((code) => permissionCodes(s.user).includes(code))
            if (has([PERMISSIONS.PERM_TASK_VIEW_OWN])) return '/tasks'
            if (has(adminPermissions)) return '/admin'
            if (has(systemPermissions)) return '/system'
            return '/profile'
        },
        hasPermission: (s) => (code: string) => isSuperUser(s.user) || permissionCodes(s.user).includes(code),
        hasAnyPermission: (s) => (codes: string[]) => isSuperUser(s.user) || codes.some((code) => permissionCodes(s.user).includes(code))
    },
    actions: {
        async load() {
            const revision = currentSessionRevision()
            const res: any = await api('/auth/me')
            if (revision !== currentSessionRevision()) return
            this.user = res.user
            this.loaded = true
        },
        async login(principal: string, password: string, locale: string) {
            const revision = advanceSessionRevision()
            await api('/auth/login', { method: 'POST', body: JSON.stringify({ principal, password, locale }) })
            if (revision !== currentSessionRevision()) return
            await this.load()
        },
        async loginWithPasskey(signal: AbortSignal) {
            const revision = advanceSessionRevision()
            await explicitPasskeyLogin(signal)
            if (revision !== currentSessionRevision()) return
            await this.load()
            if (this.user?.id) markPasskeyOnboardingShown(this.user.id)
        },
        async loginWithConditionalPasskey(signal: AbortSignal) {
            const revision = advanceSessionRevision()
            await conditionalPasskeyLogin(signal)
            if (revision !== currentSessionRevision()) return
            await this.load()
            if (this.user?.id) markPasskeyOnboardingShown(this.user.id)
        },
        clear() {
            advanceSessionRevision()
            this.user = null
            this.loaded = true
        },
        async logout() {
            await api('/auth/logout', { method: 'POST' })
            this.clear()
        }
    }
})
