import { nextTick, onBeforeUnmount, onMounted, ref, watch, type CSSProperties, type Ref } from 'vue'

export function useSlidingIndicator<T>(activeValue: Ref<T>, activeSelector: string) {
    const containerRef = ref<HTMLElement | null>(null)
    const indicatorStyle = ref<CSSProperties>({ opacity: '0' })
    let animationFrame = 0
    let resizeObserver: ResizeObserver | null = null
    let mutationObserver: MutationObserver | null = null
    let mounted = false

    async function syncIndicator() {
        await nextTick()
        if (!mounted) return
        const container = containerRef.value
        const activeItem = container?.querySelector<HTMLElement>(activeSelector)
        if (!container || !activeItem || activeItem.offsetWidth === 0 || activeItem.offsetHeight === 0) {
            indicatorStyle.value = { opacity: '0' }
            return
        }

        indicatorStyle.value = {
            width: `${activeItem.offsetWidth}px`,
            height: `${activeItem.offsetHeight}px`,
            transform: `translate3d(${activeItem.offsetLeft}px, ${activeItem.offsetTop}px, 0)`,
            opacity: '1'
        }
    }

    function scheduleSync() {
        if (animationFrame) window.cancelAnimationFrame(animationFrame)
        animationFrame = window.requestAnimationFrame(() => {
            animationFrame = 0
            void syncIndicator()
        })
    }

    function observeContainer(container: HTMLElement | null) {
        resizeObserver?.disconnect()
        mutationObserver?.disconnect()
        resizeObserver = null
        mutationObserver = null
        if (!container) return

        resizeObserver = new ResizeObserver(scheduleSync)
        resizeObserver.observe(container)
        mutationObserver = new MutationObserver(scheduleSync)
        mutationObserver.observe(container, {
            attributes: true,
            attributeFilter: ['class'],
            childList: true,
            characterData: true,
            subtree: true
        })
        scheduleSync()
    }

    watch(activeValue, scheduleSync, { flush: 'post' })
    watch(
        containerRef,
        (container) => {
            if (mounted) observeContainer(container)
        },
        { flush: 'post' }
    )

    onMounted(() => {
        mounted = true
        window.addEventListener('resize', scheduleSync, { passive: true })
        observeContainer(containerRef.value)
    })

    onBeforeUnmount(() => {
        mounted = false
        if (animationFrame) window.cancelAnimationFrame(animationFrame)
        resizeObserver?.disconnect()
        mutationObserver?.disconnect()
        window.removeEventListener('resize', scheduleSync)
    })

    return {
        containerRef,
        indicatorStyle,
        refreshIndicator: scheduleSync
    }
}
