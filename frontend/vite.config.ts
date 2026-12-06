import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
import { fileURLToPath } from 'node:url'

export default defineConfig({
    plugins: [vue()],
    build: {
        outDir: fileURLToPath(new URL('../dist/frontend/', import.meta.url)),
        emptyOutDir: true,
        rollupOptions: {
            output: {
                manualChunks: {
                    vue: ['vue', 'vue-router', 'pinia'],
                    naive: ['naive-ui']
                }
            }
        }
    },
    server: {
        proxy: {
            '/api': 'http://127.0.0.1:1471'
        }
    }
})
