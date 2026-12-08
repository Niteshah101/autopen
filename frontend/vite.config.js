import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// `npm run dev` gives hot reload on :3100 and forwards API calls to the backend.
export default defineConfig({
  plugins: [react()],
  server: {
    host: '127.0.0.1',
    port: 3100,
    strictPort: true,
    proxy: { '/api': 'http://127.0.0.1:8100' },
  },
})
