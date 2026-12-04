import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Dev server proxies API calls to a locally running `cutsheet serve`
// (default listen 127.0.0.1:8633), so the UI dev loop needs no CORS setup.
// changeOrigin stays false: the proxied request keeps the browser's Host
// (localhost:5173), which matches the browser's Origin. The server's
// tokenless first-run mode refuses requests whose Origin does not match Host.
const api = { target: "http://127.0.0.1:8633", changeOrigin: false };

export default defineConfig({
  plugins: [react()],
  build: {
    outDir: "dist",
  },
  server: {
    proxy: {
      "/api": api,
      "/healthz": api,
    },
  },
});
