<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from 'vue'

type NestPoint = {
    x: number
    y: number
    velocityX: number
    velocityY: number
    radius: number
    opacity: number
}

const canvasRef = ref<HTMLCanvasElement | null>(null)
const points: NestPoint[] = []
const pointer = {
    x: 0,
    y: 0,
    opacity: 0,
    targetOpacity: 0
}

let context: CanvasRenderingContext2D | null = null
let surface: HTMLElement | null = null
let width = 0
let height = 0
let offsetLeft = 0
let offsetTop = 0
let pixelRatio = 1
let animationFrame: number | null = null
let lastDrawTime = 0
let frameNumber = 0
let prefersReducedMotion = false
let coarsePointer = false
let resizeObserver: ResizeObserver | null = null
let motionQuery: MediaQueryList | null = null
let pointerQuery: MediaQueryList | null = null

function updateBounds() {
    const canvas = canvasRef.value
    if (!canvas) return
    const rect = canvas.getBoundingClientRect()
    offsetLeft = rect.left
    offsetTop = rect.top
}

function pointCount() {
    const density = coarsePointer ? 18000 : 26000
    const min = coarsePointer ? 18 : 42
    const max = coarsePointer ? 28 : 64
    return Math.max(min, Math.min(max, Math.round((width * height) / density)))
}

function createPoint(): NestPoint {
    const angle = Math.random() * Math.PI * 2
    const speed = 0.006 + Math.random() * 0.01

    return {
        x: Math.random() * width,
        y: Math.random() * height,
        velocityX: Math.cos(angle) * speed,
        velocityY: Math.sin(angle) * speed,
        radius: 0.7 + Math.random() * 0.65,
        opacity: 0.24 + Math.random() * 0.2
    }
}

function rebuildPoints() {
    points.splice(0)
    const count = pointCount()
    for (let index = 0; index < count; index += 1) points.push(createPoint())
}

function movePoints(elapsed: number) {
    for (const point of points) {
        point.x += point.velocityX * elapsed
        point.y += point.velocityY * elapsed

        if (point.x <= 0) {
            point.x = 0
            point.velocityX = Math.abs(point.velocityX)
        } else if (point.x >= width) {
            point.x = width
            point.velocityX = -Math.abs(point.velocityX)
        }

        if (point.y <= 0) {
            point.y = 0
            point.velocityY = Math.abs(point.velocityY)
        } else if (point.y >= height) {
            point.y = height
            point.velocityY = -Math.abs(point.velocityY)
        }
    }
}

function drawPointConnections() {
    if (!context) return 0

    const maxDistance = coarsePointer ? 118 : 142
    const maxDistanceSquared = maxDistance * maxDistance
    let linkCount = 0

    for (let first = 0; first < points.length; first += 1) {
        const firstPoint = points[first]
        for (let second = first + 1; second < points.length; second += 1) {
            const secondPoint = points[second]
            const deltaX = firstPoint.x - secondPoint.x
            const deltaY = firstPoint.y - secondPoint.y
            const distanceSquared = deltaX * deltaX + deltaY * deltaY
            if (distanceSquared >= maxDistanceSquared) continue

            const strength = 1 - distanceSquared / maxDistanceSquared
            context.beginPath()
            context.moveTo(firstPoint.x, firstPoint.y)
            context.lineTo(secondPoint.x, secondPoint.y)
            context.strokeStyle = `rgba(34, 130, 150, ${strength * 0.18})`
            context.lineWidth = 0.55 + strength * 0.28
            context.stroke()
            linkCount += 1
        }
    }

    return linkCount
}

function drawPointerConnections() {
    if (!context || pointer.opacity <= 0.01) return 0

    const maxDistance = coarsePointer ? 0 : 190
    const maxDistanceSquared = maxDistance * maxDistance
    let linkCount = 0

    for (const point of points) {
        const deltaX = point.x - pointer.x
        const deltaY = point.y - pointer.y
        const distanceSquared = deltaX * deltaX + deltaY * deltaY
        if (distanceSquared >= maxDistanceSquared) continue

        const strength = 1 - distanceSquared / maxDistanceSquared
        context.beginPath()
        context.moveTo(pointer.x, pointer.y)
        context.lineTo(point.x, point.y)
        context.strokeStyle = `rgba(8, 112, 137, ${pointer.opacity * strength * 0.32})`
        context.lineWidth = 0.65 + strength * 0.42
        context.stroke()
        linkCount += 1
    }

    return linkCount
}

function drawPoints() {
    if (!context) return

    for (const point of points) {
        context.beginPath()
        context.arc(point.x, point.y, point.radius, 0, Math.PI * 2)
        context.fillStyle = `rgba(25, 126, 148, ${point.opacity})`
        context.fill()
    }
}

function draw(elapsed = 0) {
    const canvas = canvasRef.value
    if (!canvas || !context) return

    if (elapsed > 0) {
        movePoints(elapsed)
        const pointerStep = Math.min(1, elapsed / 140)
        pointer.opacity += (pointer.targetOpacity - pointer.opacity) * pointerStep
    }

    context.setTransform(pixelRatio, 0, 0, pixelRatio, 0, 0)
    context.clearRect(0, 0, width, height)
    context.lineCap = 'round'

    const linkCount = drawPointConnections()
    const pointerLinkCount = drawPointerConnections()
    drawPoints()
    frameNumber += 1

    canvas.dataset.points = String(points.length)
    canvas.dataset.links = String(linkCount)
    canvas.dataset.pointerLinks = String(pointerLinkCount)
    canvas.dataset.frame = String(frameNumber)
    canvas.dataset.state = prefersReducedMotion ? 'static' : document.hidden ? 'paused' : 'animated'
}

function animate(time: number) {
    animationFrame = window.requestAnimationFrame(animate)
    const frameInterval = coarsePointer ? 42 : 32
    if (time - lastDrawTime < frameInterval) return

    const elapsed = lastDrawTime === 0 ? frameInterval : Math.min(50, time - lastDrawTime)
    lastDrawTime = time
    draw(elapsed)
}

function startAnimation() {
    if (animationFrame !== null || prefersReducedMotion || document.hidden) return
    lastDrawTime = 0
    animationFrame = window.requestAnimationFrame(animate)
}

function stopAnimation() {
    if (animationFrame === null) return
    window.cancelAnimationFrame(animationFrame)
    animationFrame = null
    lastDrawTime = 0
}

function resize() {
    const canvas = canvasRef.value
    if (!canvas) return

    const rect = canvas.getBoundingClientRect()
    width = Math.max(1, Math.round(rect.width))
    height = Math.max(1, Math.round(rect.height))
    offsetLeft = rect.left
    offsetTop = rect.top
    pixelRatio = Math.min(window.devicePixelRatio || 1, 1.5)
    canvas.width = Math.round(width * pixelRatio)
    canvas.height = Math.round(height * pixelRatio)
    context = canvas.getContext('2d')
    pointer.opacity = 0
    pointer.targetOpacity = 0
    rebuildPoints()
    draw()
    startAnimation()
}

function handlePointerMove(event: PointerEvent) {
    if (event.pointerType === 'touch' || prefersReducedMotion || coarsePointer) return

    const x = event.clientX - offsetLeft
    const y = event.clientY - offsetTop
    if (x < 0 || x > width || y < 0 || y > height) return

    pointer.x = x
    pointer.y = y
    pointer.targetOpacity = 1
}

function handlePointerLeave() {
    pointer.targetOpacity = 0
}

function handleVisibilityChange() {
    const canvas = canvasRef.value
    if (document.hidden) {
        stopAnimation()
        if (canvas) canvas.dataset.state = 'paused'
        return
    }

    if (prefersReducedMotion) {
        draw()
    } else {
        startAnimation()
    }
}

function handleMotionPreference(event: MediaQueryListEvent | MediaQueryList) {
    prefersReducedMotion = event.matches
    const canvas = canvasRef.value
    if (canvas) canvas.dataset.motion = prefersReducedMotion ? 'reduced' : 'animated'
    pointer.opacity = 0
    pointer.targetOpacity = 0

    if (prefersReducedMotion) {
        stopAnimation()
        draw()
    } else {
        startAnimation()
    }
}

function handlePointerPreference(event: MediaQueryListEvent | MediaQueryList) {
    coarsePointer = event.matches
    resize()
}

onMounted(() => {
    const canvas = canvasRef.value
    if (!canvas || !canvas.parentElement) return

    surface = canvas.parentElement
    motionQuery = window.matchMedia('(prefers-reduced-motion: reduce)')
    pointerQuery = window.matchMedia('(pointer: coarse)')
    prefersReducedMotion = motionQuery.matches
    coarsePointer = pointerQuery.matches
    canvas.dataset.motion = prefersReducedMotion ? 'reduced' : 'animated'

    resizeObserver = new ResizeObserver(resize)
    resizeObserver.observe(canvas)
    surface.addEventListener('pointermove', handlePointerMove, { passive: true })
    surface.addEventListener('pointerleave', handlePointerLeave, { passive: true })
    window.addEventListener('scroll', updateBounds, { passive: true, capture: true })
    document.addEventListener('visibilitychange', handleVisibilityChange)
    motionQuery.addEventListener('change', handleMotionPreference)
    pointerQuery.addEventListener('change', handlePointerPreference)
    resize()
})

onBeforeUnmount(() => {
    stopAnimation()
    resizeObserver?.disconnect()
    motionQuery?.removeEventListener('change', handleMotionPreference)
    pointerQuery?.removeEventListener('change', handlePointerPreference)
    surface?.removeEventListener('pointermove', handlePointerMove)
    surface?.removeEventListener('pointerleave', handlePointerLeave)
    window.removeEventListener('scroll', updateBounds, { capture: true })
    document.removeEventListener('visibilitychange', handleVisibilityChange)
})
</script>

<template>
    <canvas ref="canvasRef" class="login-nest-field" aria-hidden="true"></canvas>
</template>
