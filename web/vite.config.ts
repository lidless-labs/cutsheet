import { BlockList, isIPv6 } from "node:net";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Dev server proxies API calls to a locally running `cutsheet serve`
// (default listen 127.0.0.1:8633), so the UI dev loop needs no CORS setup.
// changeOrigin stays false: the proxied request keeps the browser's Host
// (localhost:5173), which matches the browser's Origin. The server's
// tokenless first-run mode refuses requests whose Origin does not match Host.
const api = { target: "http://127.0.0.1:8633", changeOrigin: false };
const loopback = new BlockList();
loopback.addSubnet("127.0.0.0", 8);
loopback.addAddress("::1", "ipv6");

export default defineConfig({
  plugins: [react()],
  build: {
    outDir: "dist",
  },
  server: {
    proxy: {
      "/api": {
        ...api,
        configure(proxy) {
          proxy.on("proxyReq", (proxyReq, req) => {
            const address = req.socket.remoteAddress;
            // The API sees a loopback connection from Vite for every client.
            if (!address || !loopback.check(address, isIPv6(address) ? "ipv6" : "ipv4")) {
              proxyReq.setHeader("X-Forwarded-For", address ?? "unknown");
            }
          });
        },
      },
      "/healthz": api,
    },
  },
});
