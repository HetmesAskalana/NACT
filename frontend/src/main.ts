import { createApp } from 'vue'
import { createPinia } from 'pinia'
import {
    NAlert,
    NButton,
    NCheckbox,
    NCheckboxGroup,
    NCollapse,
    NCollapseItem,
    NConfigProvider,
    NDivider,
    NEmpty,
    NForm,
    NFormItem,
    NIcon,
    NInput,
    NInputNumber,
    NMessageProvider,
    NModal,
    NPopconfirm,
    NSelect,
    NSwitch,
    NTabPane,
    NTabs,
    NTag,
    NTooltip
} from 'naive-ui'
import App from './App.vue'
import { setUnauthorizedHandler } from './api/http'
import { completeAssetRecovery, installAssetRecovery } from './assetRecovery'
import router from './router'
import { useSession } from './stores/session'
import './style.css'

installAssetRecovery()

const app = createApp(App)
Object.entries({
    NAlert,
    NButton,
    NCheckbox,
    NCheckboxGroup,
    NCollapse,
    NCollapseItem,
    NConfigProvider,
    NDivider,
    NEmpty,
    NForm,
    NFormItem,
    NIcon,
    NInput,
    NInputNumber,
    NMessageProvider,
    NModal,
    NPopconfirm,
    NSelect,
    NSwitch,
    NTabPane,
    NTabs,
    NTag,
    NTooltip
}).forEach(([name, component]) => app.component(name, component))

app.use(createPinia()).use(router)

setUnauthorizedHandler(() => {
    const session = useSession()
    session.clear()
    const path = router.currentRoute.value.path
    if (path !== '/login'
            && path !== '/account/verify'
            && path !== '/account/passkey'
            && path !== '/passkey-setup') {
        router.replace({ path: '/login', query: { expired: '1' } }).catch(() => undefined)
    }
})

app.mount('#app')
router.isReady().then(completeAssetRecovery).catch(() => undefined)
