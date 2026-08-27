import axios from "axios";

export const API_BASE = import.meta.env.VITE_API_BASE || "http://localhost:8000";
const WS_BASE = API_BASE.replace(/^http/, "ws");

export const api = axios.create({ baseURL: API_BASE });

export async function startScan(payload) {
  const { data } = await api.post("/api/scan", payload);
  return data;
}

export async function getScan(scanId) {
  const { data } = await api.get(`/api/scans/${scanId}`);
  return data;
}

export async function listScans() {
  const { data } = await api.get("/api/scans");
  return data;
}

export async function getCatalog() {
  const { data } = await api.get("/api/payload-catalog");
  return data;
}

export async function getJudgeProviders() {
  const { data } = await api.get("/api/judge-providers");
  return data;
}

export async function runManualTest(payload) {
  const { data } = await api.post("/api/manual-test", payload);
  return data;
}

export async function compareScans(beforeId, afterId) {
  const { data } = await api.get("/api/compare", { params: { before: beforeId, after: afterId } });
  return data;
}

export function connectScanSocket(scanId, handlers) {
  const ws = new WebSocket(`${WS_BASE}/ws/scan/${scanId}`);
  ws.onmessage = (evt) => {
    const msg = JSON.parse(evt.data);
    handlers.onMessage?.(msg);
  };
  ws.onerror = (e) => handlers.onError?.(e);
  ws.onclose = () => handlers.onClose?.();
  return ws;
}

export function reportHtmlUrl(scanId) {
  return `${API_BASE}/api/scans/${scanId}/report.html`;
}
export function reportJsonUrl(scanId) {
  return `${API_BASE}/api/scans/${scanId}/report.json`;
}
