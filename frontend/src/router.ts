import { createRouter, createWebHistory } from 'vue-router'
import { ApiError } from './api/http'
import { adminPermissions, systemPermissions, PERMISSIONS, useSession } from './stores/session'
import { capturePasskeyAuthorizationFragment } from './webauthn'

capturePasskeyAuthorizationFragment()

const router = createRouter({
    history: createWebHistory(),
    routes: [
        { path: '/login', component: () => import('./views/LoginView.vue') },
        { path: '/account/verify', component: () => import('./views/AccountVerificationView.vue') },
        { path: '/account/passkey', component: () => import('./views/PasskeyAuthorizationView.vue') },
        { path: '/service-unavailable', component: () => import('./views/ServiceUnavailableView.vue'), meta: { sessionOptional: true, standalone: true } },
        { path: '/', redirect: '/tasks' },
        { path: '/tasks', component: () => import('./views/TasksView.vue'), meta: { requiredAny: [PERMISSIONS.PERM_TASK_VIEW_OWN] } },
        { path: '/app/tasks', redirect: '/tasks' },
        { path: '/app/tasks/:taskId', component: () => import('./views/TasksView.vue'), meta: { requiredAny: [PERMISSIONS.PERM_TASK_VIEW_OWN] } },
        { path: '/notifications', redirect: { path: '/profile', query: { section: 'notifications' } } },
        { path: '/passkey-onboarding', component: () => import('./views/PasskeyOnboardingView.vue') },
        { path: '/passkey-setup', component: () => import('./views/PasskeySetupView.vue') },
        { path: '/profile', component: () => import('./views/ProfileView.vue') },
        { path: '/admin', component: () => import('./views/AdminView.vue'), meta: { requiredAny: adminPermissions } },
        { path: '/system', component: () => import('./views/SystemView.vue'), meta: { requiredAny: systemPermissions } },
        { path: '/:pathMatch(.*)*', component: () => import('./views/NotFoundView.vue'), meta: { sessionOptional: true, standalone: true } }
    ]
})

router.beforeEach(async (to) => {
    const session = useSession()
    const immediatePublicPath = to.path === '/account/verify'
        || to.path === '/account/passkey'
        || to.meta.sessionOptional === true
    if (immediatePublicPath) return true
    if (!session.loaded) {
        try {
            await session.load()
        } catch (error: any) {
            if (error instanceof ApiError && error.status === 401) {
                session.user = null
                session.loaded = true
            } else {
                return { path: '/service-unavailable', query: { next: to.fullPath } }
            }
        }
    }
    const publicPath = to.path === '/login'
    if (!publicPath && !session.authenticated) {
        return { path: '/login', query: { next: to.fullPath } }
    }
    if (to.path === '/login' && session.authenticated) return session.homePath
    const requiredAny = to.meta.requiredAny as string[] | undefined
    if (requiredAny?.length && !session.hasAnyPermission(requiredAny))
        return { path: session.homePath, query: { denied: '1' } }
})

export default router
