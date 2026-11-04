/**
 * AutoPen front-end server.
 * Serves the static UI and proxies /api (HTTP) and /ws (WebSocket) to the
 * FastAPI backend, so the browser talks to a single origin (no CORS, WS works).
 */
const path = require("path");
const express = require("express");
const { createProxyMiddleware } = require("http-proxy-middleware");

// Load the single root .env (one level above /frontend)
require("dotenv").config({ path: path.join(__dirname, "..", ".env") });

const PORT = process.env.FRONTEND_PORT || 3000;
const BACKEND = process.env.BACKEND_URL || "http://127.0.0.1:8000";

const app = express();

// Proxy API calls to the FastAPI backend.
// NOTE: use pathFilter (not an Express mount path) so the FULL "/api/..." path
// is preserved when forwarded (http-proxy-middleware v3 strips mount prefixes).
app.use(
  createProxyMiddleware({
    target: BACKEND,
    changeOrigin: true,
    pathFilter: "/api",
  })
);

// Proxy WebSocket (live tool output)
const wsProxy = createProxyMiddleware({
  target: BACKEND,
  changeOrigin: true,
  ws: true,
  pathFilter: "/ws",
});
app.use(wsProxy);

// Static UI
app.use(express.static(path.join(__dirname, "public")));

const server = app.listen(PORT, () => {
  console.log(`[AutoPen] front-end on http://localhost:${PORT}`);
  console.log(`[AutoPen] proxying /api and /ws -> ${BACKEND}`);
});

// Required so the WebSocket upgrade is forwarded to the backend
server.on("upgrade", wsProxy.upgrade);
