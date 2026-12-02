import axios from "axios";

const baseURL = import.meta.env.VITE_API_BASE_URL || "http://localhost:8000";

const client = axios.create({ baseURL });

export const api = {
  listIncidents: (params) => client.get("/api/incidents", { params }).then((r) => r.data),
  getIncident: (id) => client.get(`/api/incidents/${id}`).then((r) => r.data),
  patchIncident: (id, body) => client.patch(`/api/incidents/${id}`, body).then((r) => r.data),
  getReportUrl: (id, format) => `${baseURL}/api/incidents/${id}/report?format=${format}`,
  listAlerts: (params) => client.get("/api/alerts", { params }).then((r) => r.data),
  getStats: () => client.get("/api/stats").then((r) => r.data),
  listRules: () => client.get("/api/rules").then((r) => r.data),
  getEvaluation: () => client.get("/api/evaluation").then((r) => r.data),
};

export default client;
