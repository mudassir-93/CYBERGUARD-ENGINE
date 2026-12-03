import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import { fileURLToPath, URL } from 'node:url'
import { defineConfig } from 'vite'

const backendHost = process.env.CYBERGUARD_HOST || '127.0.0.1'
const backendPort = process.env.CYBERGUARD_PORT || '8000'
const proxyHost = backendHost.includes(':') ? `[${backendHost}]` : backendHost

// https://vite.dev/config/
export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  server: {
    port: 5173,
    proxy: {
      // Proxy API calls to the local CyberGuard backend during development.
      '/api': {
        target: `http://${proxyHost}:${backendPort}`,
        changeOrigin: true,
      },
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
  },
})
