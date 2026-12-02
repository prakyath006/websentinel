import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../api/client";
import { owaspShortLabel } from "../constants";
import SeverityBadge from "../components/SeverityBadge";

const COLUMNS = [
  { key: "source_ip", label: "Source IP" },
  { key: "severity", label: "Severity" },
  { key: "status", label: "Status" },
  { key: "first_seen", label: "First seen" },
  { key: "last_seen", label: "Last seen" },
  { key: "alert_count", label: "Alerts" },
];

export default function Incidents() {
  const [incidents, setIncidents] = useState([]);
  const [filters, setFilters] = useState({ severity: "", status: "", ip: "" });
  const [sortKey, setSortKey] = useState("first_seen");
  const [sortDir, setSortDir] = useState("desc");
  const [error, setError] = useState(null);
  const navigate = useNavigate();

  useEffect(() => {
    const params = Object.fromEntries(Object.entries(filters).filter(([, v]) => v));
    api
      .listIncidents(params)
      .then(setIncidents)
      .catch((e) => setError(e.message));
  }, [filters]);

  const sorted = [...incidents].sort((a, b) => {
    const av = a[sortKey];
    const bv = b[sortKey];
    const cmp = av < bv ? -1 : av > bv ? 1 : 0;
    return sortDir === "asc" ? cmp : -cmp;
  });

  function toggleSort(key) {
    if (sortKey === key) {
      setSortDir(sortDir === "asc" ? "desc" : "asc");
    } else {
      setSortKey(key);
      setSortDir("asc");
    }
  }

  return (
    <div>
      <h1>Incidents</h1>

      <div style={{ display: "flex", gap: "12px", marginBottom: "16px" }}>
        <select value={filters.severity} onChange={(e) => setFilters({ ...filters, severity: e.target.value })}>
          <option value="">All severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <select value={filters.status} onChange={(e) => setFilters({ ...filters, status: e.target.value })}>
          <option value="">All statuses</option>
          <option value="open">Open</option>
          <option value="investigating">Investigating</option>
          <option value="escalated">Escalated</option>
          <option value="resolved">Resolved</option>
          <option value="false_positive">False positive</option>
        </select>
        <input
          placeholder="Filter by IP"
          value={filters.ip}
          onChange={(e) => setFilters({ ...filters, ip: e.target.value })}
        />
      </div>

      {error && <p style={{ color: "red" }}>Failed to load: {error}</p>}

      <table style={{ width: "100%", borderCollapse: "collapse", background: "white" }}>
        <thead>
          <tr style={{ textAlign: "left", borderBottom: "1px solid #e5e7eb" }}>
            {COLUMNS.map((c) => (
              <th key={c.key} onClick={() => toggleSort(c.key)} style={{ cursor: "pointer", padding: "8px" }}>
                {c.label} {sortKey === c.key ? (sortDir === "asc" ? "▲" : "▼") : ""}
              </th>
            ))}
            <th style={{ padding: "8px" }}>OWASP categories</th>
          </tr>
        </thead>
        <tbody>
          {sorted.map((incident) => (
            <tr
              key={incident.id}
              onClick={() => navigate(`/incidents/${incident.id}`)}
              style={{ borderBottom: "1px solid #f3f4f6", cursor: "pointer" }}
            >
              <td style={{ padding: "8px" }}>{incident.source_ip}</td>
              <td style={{ padding: "8px" }}>
                <SeverityBadge severity={incident.severity} />
              </td>
              <td style={{ padding: "8px" }}>{incident.status}</td>
              <td style={{ padding: "8px" }}>{new Date(incident.first_seen).toLocaleString()}</td>
              <td style={{ padding: "8px" }}>{new Date(incident.last_seen).toLocaleString()}</td>
              <td style={{ padding: "8px" }}>{incident.alert_count}</td>
              <td style={{ padding: "8px" }}>
                {incident.owasp_categories.map((c) => (
                  <span
                    key={c}
                    style={{
                      display: "inline-block",
                      background: "#e5e7eb",
                      borderRadius: "10px",
                      padding: "2px 8px",
                      marginRight: "4px",
                      fontSize: "0.75rem",
                    }}
                  >
                    {owaspShortLabel(c)}
                  </span>
                ))}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
