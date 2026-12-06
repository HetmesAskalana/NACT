<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter, RouterLink, RouterView } from 'vue-router'
import {
    ChevronDownOutline,
    ClipboardOutline,
    CloseOutline,
    LogOutOutline,
    MenuOutline,
    PersonOutline,
    SettingsOutline,
    ShieldCheckmarkOutline
} from '@vicons/ionicons5'
import { api } from './api/http'
import LocaleSelector from './components/LocaleSelector.vue'
import { useSlidingIndicator } from './composables/useSlidingIndicator'
import { useI18n, type Locale } from './i18n'
import { adminPermissions, systemPermissions, PERMISSIONS, useSession } from './stores/session'

const session = useSession()
const route = useRoute()
const router = useRouter()
const { activeLocaleConfig, locale, setLocale, t } = useI18n()
const showNav = computed(() => session.authenticated
    && route.meta.standalone !== true
    && route.path !== '/account/verify'
    && route.path !== '/account/passkey'
    && route.path !== '/passkey-onboarding'
    && route.path !== '/passkey-setup')
const activeNavPath = computed(() => router.currentRoute.value.path)
const isTasksRoute = computed(() => route.path.startsWith('/tasks') || route.path.startsWith('/app/tasks'))
const { containerRef: primaryNavRef, indicatorStyle: primaryNavIndicatorStyle } = useSlidingIndicator(activeNavPath, 'a.router-link-active')
const showTasks = computed(() => session.hasPermission(PERMISSIONS.PERM_TASK_VIEW_OWN))
const showAdmin = computed(() => session.hasAnyPermission(adminPermissions))
const showSystem = computed(() => session.hasAnyPermission(systemPermissions))
const canViewPki = computed(() => session.hasPermission(PERMISSIONS.PERM_CA_CONFIG_VIEW))
const canViewUsers = computed(() => session.hasPermission(PERMISSIONS.PERM_USER_VIEW))
const canViewTasks = computed(() => session.hasAnyPermission([
    PERMISSIONS.PERM_TASK_VIEW_ALL_ACTIVE,
    PERMISSIONS.PERM_TASK_VIEW_ALL
]))
const canViewCertificates = computed(() => session.hasPermission(PERMISSIONS.PERM_CERT_VIEW_STATUS))
const canViewAudit = computed(() => session.hasPermission(PERMISSIONS.PERM_AUDIT_VIEW))
const canManageSystem = computed(() => session.hasPermission(PERMISSIONS.PERM_SYSTEM_CONFIG_MANAGE))
const displayName = computed(() => session.user?.displayName || session.user?.username || t('account.user'))
const userInitial = computed(() => String(displayName.value).trim().slice(0, 1).toUpperCase())
const accountType = computed(() => {
    if (session.isSuper) return t('account.superAdmin')
    if (showAdmin.value || showSystem.value) return t('account.admin')
    return t('account.user')
})
const naiveLocale = computed(() => activeLocaleConfig.value.naiveLocale)
const naiveDateLocale = computed(() => activeLocaleConfig.value.naiveDateLocale)
const themeOverrides = {
    common: {
        primaryColor: '#0f7892',
        primaryColorHover: '#0a6a80',
        primaryColorPressed: '#09586d',
        primaryColorSuppl: '#0f7892',
        infoColor: '#0f7892',
        successColor: '#0e6d4d',
        warningColor: '#7c4807',
        errorColor: '#9d2732',
        borderRadius: '6px',
        fontWeightStrong: '650'
    },
    Button: {
        borderRadiusSmall: '6px',
        borderRadiusMedium: '6px',
        borderRadiusLarge: '6px'
    },
    Tag: {
        borderRadius: '999px',
        textColorInfo: '#09586d',
        textColorSuccess: '#0e6d4d',
        textColorWarning: '#7c4807',
        textColorError: '#9d2732'
    },
    Input: {
        borderRadius: '6px',
        borderFocus: '1px solid #0f7892',
        boxShadowFocus: '0 0 0 2px rgba(15, 120, 146, 0.2)'
    }
}
const caAbnormal = ref(false)
const mobileNavOpen = ref(false)
const mobileNavToggleRef = ref<HTMLButtonElement | null>(null)
const mobileNavPanelRef = ref<HTMLElement | null>(null)
type MobileNavGroup = 'profile' | 'admin' | 'system'
const expandedMobileGroup = ref<MobileNavGroup | null>(null)
const currentMobileGroup = computed<MobileNavGroup | null>(() => {
    if (route.path.startsWith('/profile')) return 'profile'
    if (route.path.startsWith('/admin')) return 'admin'
    if (route.path.startsWith('/system')) return 'system'
    return null
})
const profileMobileSections = computed(() => [
    { value: 'basic', label: t('profile.basic'), to: { path: '/profile', query: { section: 'basic' } } },
    { value: 'account', label: t('profile.accountSecurity'), to: { path: '/profile', query: { section: 'account' } } },
    session.hasPermission(PERMISSIONS.PERM_NOTIFICATION_CONFIG_OWN)
        ? { value: 'notifications', label: t('profile.notifications'), to: { path: '/profile', query: { section: 'notifications' } } } : null
].filter((item): item is NonNullable<typeof item> => item !== null))
const adminMobileSections = computed(() => [
    canViewUsers.value ? { value: 'users', label: t('admin.users'), to: { path: '/admin', query: { section: 'users' } } } : null,
    session.hasPermission(PERMISSIONS.PERM_ROLE_VIEW) ? { value: 'roles', label: t('admin.roles'), to: { path: '/admin', query: { section: 'roles' } } } : null,
    canViewTasks.value ? { value: 'tasks', label: t('admin.tasks'), to: { path: '/admin', query: { section: 'tasks' } } } : null,
    canViewCertificates.value ? { value: 'certs', label: t('admin.certificates'), to: { path: '/admin', query: { section: 'certs' } } } : null,
    canViewAudit.value ? { value: 'audit', label: t('admin.audit'), to: { path: '/admin', query: { section: 'audit' } } } : null
].filter((item): item is NonNullable<typeof item> => item !== null))
const systemMobileSections = computed(() => [
    canViewPki.value ? { value: 'overview', label: t('system.overview'), to: { path: '/system', query: { section: 'overview' } } } : null,
    canManageSystem.value ? { value: 'smtp', label: t('system.smtp'), to: { path: '/system', query: { section: 'smtp' } } } : null,
    canViewPki.value ? { value: 'pki', label: 'PKI / CA', to: { path: '/system', query: { section: 'pki' } } } : null
].filter((item): item is NonNullable<typeof item> => item !== null))
const activeProfileSection = computed(() => {
    const requested = String(route.query.section || '')
    if (requested === 'email' || requested === 'security') return 'account'
    return profileMobileSections.value.some((item) => item.value === requested) ? requested : 'basic'
})
const activeAdminSection = computed(() => {
    const requested = String(route.query.section || '')
    return adminMobileSections.value.some((item) => item.value === requested)
        ? requested
        : adminMobileSections.value[0]?.value || ''
})
const activeSystemSection = computed(() => {
    const requested = String(route.query.section || '')
    return systemMobileSections.value.some((item) => item.value === requested)
        ? requested
        : systemMobileSections.value[0]?.value || ''
})
let caHealthTimer: number | undefined
let localeRequest = 0
let syncedUserId: number | null = null
let mobileNavReturnFocus: HTMLElement | null = null

async function loadCaHealth() {
    if (!session.authenticated) {
        caAbnormal.value = false
        return
    }
    const health = await api<{ ca_abnormal: boolean }>('/pki/health', { method: 'POST' }).catch(() => null)
    if (health) caAbnormal.value = Boolean(health.ca_abnormal)
}

function preferredLocale(user: any): Locale | null {
    const value = user?.preferredLocale ?? user?.preferred_locale
    return value === 'zh' || value === 'en' || value === 'ja' ? value : null
}

async function persistLocale(next: Locale) {
    if (!session.authenticated || preferredLocale(session.user) === next) return
    const request = ++localeRequest
    try {
        await api('/profile/locale', { method: 'PUT', body: JSON.stringify({ locale: next }) })
        if (request === localeRequest && session.user) {
            session.user = { ...session.user, preferredLocale: next, preferred_locale: next }
        }
    } catch {
    }
}

async function logout() {
    try {
        await session.logout()
    } catch {
        session.user = null
    }
    caAbnormal.value = false
    mobileNavOpen.value = false
    router.push('/login')
}

function closeMobileNav() {
    const shouldRestoreFocus = mobileNavOpen.value
    mobileNavOpen.value = false
    if (shouldRestoreFocus) {
        void nextTick(() => (mobileNavReturnFocus || mobileNavToggleRef.value)?.focus())
    }
}

function dismissPermissionNotice() {
    const query = { ...route.query }
    delete query.denied
    void router.replace({ path: route.path, query })
}

function toggleMobileNav() {
    if (mobileNavOpen.value) {
        closeMobileNav()
        return
    }
    mobileNavReturnFocus = document.activeElement instanceof HTMLElement
        ? document.activeElement
        : mobileNavToggleRef.value
    expandedMobileGroup.value = currentMobileGroup.value
    mobileNavOpen.value = true
}

function toggleMobileGroup(group: MobileNavGroup) {
    expandedMobileGroup.value = expandedMobileGroup.value === group ? null : group
}

function handleKeydown(event: KeyboardEvent) {
    if (event.key === 'Escape' && mobileNavOpen.value) {
        event.preventDefault()
        closeMobileNav()
        return
    }
    if (event.key !== 'Tab' || !mobileNavOpen.value || !mobileNavPanelRef.value) return
    const focusable = Array.from(mobileNavPanelRef.value.querySelectorAll<HTMLElement>(
        'a[href], button:not([disabled]), input:not([disabled]), [tabindex]:not([tabindex="-1"])'
    )).filter((element) => element.offsetParent !== null)
    if (!focusable.length) return
    const first = focusable[0]
    const last = focusable[focusable.length - 1]
    if (event.shiftKey && document.activeElement === first) {
        event.preventDefault()
        last.focus()
    } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault()
        first.focus()
    }
}

watch(
    () => [session.loaded, session.authenticated, session.user?.id],
    () => loadCaHealth(),
    { immediate: true }
)

watch(
    () => session.user,
    (user) => {
        if (!user) {
            syncedUserId = null
            return
        }
        const userId = Number(user.id)
        if (syncedUserId === userId) return
        syncedUserId = userId
        const saved = preferredLocale(user)
        if (saved && saved !== locale.value) setLocale(saved)
        else if (!saved) persistLocale(locale.value)
    },
    { immediate: true }
)

watch(locale, (next) => persistLocale(next))
watch(() => router.currentRoute.value.fullPath, closeMobileNav)
watch(mobileNavOpen, (open) => {
    document.body.classList.toggle('mobile-nav-open', open)
    if (open) {
        expandedMobileGroup.value = currentMobileGroup.value
        void nextTick(() => {
            mobileNavPanelRef.value?.querySelector<HTMLElement>('button, a[href]')?.focus()
        })
    }
})

onMounted(() => {
    caHealthTimer = window.setInterval(loadCaHealth, 300000)
    window.addEventListener('keydown', handleKeydown)
})

onBeforeUnmount(() => {
    if (caHealthTimer) window.clearInterval(caHealthTimer)
    document.body.classList.remove('mobile-nav-open')
    window.removeEventListener('keydown', handleKeydown)
})
</script>

<template>
    <n-config-provider :theme-overrides="themeOverrides" :locale="naiveLocale" :date-locale="naiveDateLocale">
        <n-message-provider>
            <div class="app-shell" :class="{ 'app-shell-authenticated': showNav }">
                <header v-if="showNav" class="topbar">
                    <div class="topbar-inner">
                        <RouterLink class="brand" :to="session.homePath" aria-label="NACT">
                            <span class="brand-word" aria-hidden="true">N<span class="brand-accent">ACT</span></span>
                        </RouterLink>
                        <nav ref="primaryNavRef" class="primary-nav" :aria-label="t('app.mainNavigation')">
                            <span class="nav-indicator" :style="primaryNavIndicatorStyle" aria-hidden="true"></span>
                            <RouterLink v-if="showTasks" to="/tasks" :class="{ 'router-link-active': isTasksRoute }" :aria-current="isTasksRoute ? 'page' : undefined">
                                <n-icon><ClipboardOutline /></n-icon>
                                <span>{{ t('app.tasks') }}</span>
                            </RouterLink>
                            <RouterLink to="/profile">
                                <n-icon><PersonOutline /></n-icon>
                                <span>{{ t('app.profile') }}</span>
                            </RouterLink>
                            <RouterLink v-if="showAdmin" to="/admin">
                                <n-icon><ShieldCheckmarkOutline /></n-icon>
                                <span>{{ t('app.admin') }}</span>
                            </RouterLink>
                            <RouterLink v-if="showSystem" to="/system">
                                <n-icon><SettingsOutline /></n-icon>
                                <span>{{ t('app.system') }}</span>
                            </RouterLink>
                        </nav>
                        <div class="userbox">
                            <LocaleSelector />
                            <RouterLink class="user-identity" to="/profile" :aria-label="t('app.openProfile')">
                                <span class="user-avatar">{{ userInitial }}</span>
                                <span class="user-copy">
                                    <strong>{{ displayName }}</strong>
                                    <small>{{ accountType }}</small>
                                </span>
                            </RouterLink>
                            <n-tooltip>
                                <template #trigger>
                                    <button class="icon-button" type="button" :aria-label="t('app.logout')" @click="logout">
                                        <n-icon size="18"><LogOutOutline /></n-icon>
                                    </button>
                                </template>
                                {{ t('app.logout') }}
                            </n-tooltip>
                        </div>
                        <button
                            ref="mobileNavToggleRef"
                            class="icon-button mobile-nav-toggle"
                            type="button"
                            :aria-label="mobileNavOpen ? t('app.closeNavigation') : t('app.openNavigation')"
                            :aria-expanded="mobileNavOpen"
                            aria-controls="mobile-main-navigation"
                            @click="toggleMobileNav"
                        >
                            <n-icon size="21"><CloseOutline v-if="mobileNavOpen" /><MenuOutline v-else /></n-icon>
                        </button>
                    </div>
                </header>
                <Transition name="mobile-nav">
                    <div v-if="mobileNavOpen" class="mobile-nav-layer">
                        <button class="mobile-nav-backdrop" type="button" :aria-label="t('app.closeNavigation')" @click="closeMobileNav"></button>
                        <aside
                            id="mobile-main-navigation"
                            ref="mobileNavPanelRef"
                            class="mobile-nav-panel"
                            role="dialog"
                            aria-modal="true"
                            :aria-label="t('app.mainNavigation')"
                        >
                            <div class="mobile-nav-head">
                                <strong>N<span class="brand-accent">ACT</span></strong>
                                <button class="icon-button" type="button" :aria-label="t('app.closeNavigation')" @click="closeMobileNav">
                                    <n-icon size="20"><CloseOutline /></n-icon>
                                </button>
                            </div>
                            <nav class="mobile-primary-nav">
                                <RouterLink v-if="showTasks" class="mobile-nav-item" to="/tasks" :class="{ active: isTasksRoute }" :aria-current="isTasksRoute ? 'page' : undefined" @click="closeMobileNav">
                                    <n-icon><ClipboardOutline /></n-icon><span>{{ t('app.tasks') }}</span>
                                </RouterLink>
                                <section class="mobile-nav-group" :class="{ active: currentMobileGroup === 'profile' }">
                                    <button
                                        class="mobile-nav-group-toggle"
                                        type="button"
                                        :aria-expanded="expandedMobileGroup === 'profile'"
                                        aria-controls="mobile-profile-sections"
                                        @click="toggleMobileGroup('profile')"
                                    >
                                        <n-icon><PersonOutline /></n-icon><span>{{ t('app.profile') }}</span>
                                        <n-icon class="mobile-nav-chevron" :class="{ rotated: expandedMobileGroup === 'profile' }"><ChevronDownOutline /></n-icon>
                                    </button>
                                    <Transition name="mobile-subnav">
                                        <div v-if="expandedMobileGroup === 'profile'" id="mobile-profile-sections" class="mobile-subnav">
                                            <RouterLink
                                                v-for="item in profileMobileSections"
                                                :key="item.value"
                                                :to="item.to"
                                                :class="{ active: currentMobileGroup === 'profile' && activeProfileSection === item.value }"
                                                :aria-current="currentMobileGroup === 'profile' && activeProfileSection === item.value ? 'page' : undefined"
                                                @click="closeMobileNav"
                                            >{{ item.label }}</RouterLink>
                                        </div>
                                    </Transition>
                                </section>
                                <section v-if="showAdmin" class="mobile-nav-group" :class="{ active: currentMobileGroup === 'admin' }">
                                    <button
                                        class="mobile-nav-group-toggle"
                                        type="button"
                                        :aria-expanded="expandedMobileGroup === 'admin'"
                                        aria-controls="mobile-admin-sections"
                                        @click="toggleMobileGroup('admin')"
                                    >
                                        <n-icon><ShieldCheckmarkOutline /></n-icon><span>{{ t('app.admin') }}</span>
                                        <n-icon class="mobile-nav-chevron" :class="{ rotated: expandedMobileGroup === 'admin' }"><ChevronDownOutline /></n-icon>
                                    </button>
                                    <Transition name="mobile-subnav">
                                        <div v-if="expandedMobileGroup === 'admin'" id="mobile-admin-sections" class="mobile-subnav">
                                            <RouterLink
                                                v-for="item in adminMobileSections"
                                                :key="item.value"
                                                :to="item.to"
                                                :class="{ active: currentMobileGroup === 'admin' && activeAdminSection === item.value }"
                                                :aria-current="currentMobileGroup === 'admin' && activeAdminSection === item.value ? 'page' : undefined"
                                                @click="closeMobileNav"
                                            >{{ item.label }}</RouterLink>
                                        </div>
                                    </Transition>
                                </section>
                                <section v-if="showSystem" class="mobile-nav-group" :class="{ active: currentMobileGroup === 'system' }">
                                    <button
                                        class="mobile-nav-group-toggle"
                                        type="button"
                                        :aria-expanded="expandedMobileGroup === 'system'"
                                        aria-controls="mobile-system-sections"
                                        @click="toggleMobileGroup('system')"
                                    >
                                        <n-icon><SettingsOutline /></n-icon><span>{{ t('app.system') }}</span>
                                        <n-icon class="mobile-nav-chevron" :class="{ rotated: expandedMobileGroup === 'system' }"><ChevronDownOutline /></n-icon>
                                    </button>
                                    <Transition name="mobile-subnav">
                                        <div v-if="expandedMobileGroup === 'system'" id="mobile-system-sections" class="mobile-subnav">
                                            <RouterLink
                                                v-for="item in systemMobileSections"
                                                :key="item.value"
                                                :to="item.to"
                                                :class="{ active: currentMobileGroup === 'system' && activeSystemSection === item.value }"
                                                :aria-current="currentMobileGroup === 'system' && activeSystemSection === item.value ? 'page' : undefined"
                                                @click="closeMobileNav"
                                            >{{ item.label }}</RouterLink>
                                        </div>
                                    </Transition>
                                </section>
                            </nav>
                            <div class="mobile-nav-account">
                                <LocaleSelector />
                                <RouterLink class="user-identity" :to="{ path: '/profile', query: { section: 'basic' } }" @click="closeMobileNav">
                                    <span class="user-avatar">{{ userInitial }}</span>
                                    <span class="user-copy"><strong>{{ displayName }}</strong><small>{{ accountType }}</small></span>
                                </RouterLink>
                                <button class="mobile-logout" type="button" @click="logout">
                                    <n-icon><LogOutOutline /></n-icon><span>{{ t('app.logout') }}</span>
                                </button>
                            </div>
                        </aside>
                    </div>
                </Transition>
                <div v-if="showNav && (caAbnormal || route.query.denied)" class="global-warning-stack">
                    <div v-if="route.query.denied" class="global-warning" role="alert">
                        <span>{{ t('error.forbidden') }}</span>
                        <button class="icon-button" type="button" :title="t('common.close')" :aria-label="t('common.close')" @click="dismissPermissionNotice">
                            <n-icon><CloseOutline /></n-icon>
                        </button>
                    </div>
                    <div v-if="caAbnormal" class="global-warning error">
                        <span v-if="canViewPki">
                            {{ t('app.caProblemPrivileged') }}<RouterLink to="/system?section=pki">{{ t('app.caProblemView') }}</RouterLink>
                        </span>
                        <span v-else>{{ t('app.caProblemUser') }}</span>
                    </div>
                </div>
                <RouterView />
            </div>
        </n-message-provider>
    </n-config-provider>
</template>
