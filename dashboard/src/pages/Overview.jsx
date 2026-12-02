import { useEffect, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api } from "../api/client";
import { owaspShortLabel } from "../constants";

function KpiCard({ label, value }) {
  return (
    <div
      style={{
        background: "white",
        border: "1px solid #e5e7eb",
        borderRadius: "8px",
        padding: "16px",
        flex: 1,
      }}
    >
      <div style={{ fontSize: "0.85rem", color: "#6b7280" }}>{label}</div>
      <div style={{ fontSize: "2rem", fontWeight: 700 }}>{value}</div>
    </div>
  );
}

export default function Overview() {
  const [stats, setStats] = useState(null);
  const [incidents, setIncidents] = useState([]);
  const [error, setError] = useState(null);

  useEffect(() => {
    Promise.all([api.getStats(), api.listIncidents()])
      .then(([s, i]) => {
        setStats(s);
        setIncidents(i);
      })
      .catch((e) => setError(e.message));
  }, []);

  if (error) return <p style={{ color: "red" }}>Failed to load: {error}</p>;
  if (!stats) return <p>Loading...</p>;

  const openIncidents = incidents.filter((i) => i.status === "open").length;
  const criticalCount = stats.by_severity.critical || 0;
  const totalIncidents = incidents.length;
  const since24h = Date.now() - 24 * 60 * 60 * 1000;
  const alertsLast24h = stats.alerts_over_time
    .filter((b) => new Date(b.bucket_start).getTime() >= since24h)
    .reduce((sum, b) => sum + b.count, 0);

  const owaspData = Object.entries(stats.by_owasp_category).map(([category, count]) => ({
    name: owaspShortLabel(category),
    count,
  }));

  const timeData = stats.alerts_over_time.map((b) => ({
    time: new Date(b.bucket_start).toLocaleTimeString(),
    count: b.count,
  }));

  return (
    <div>
      <h1>Overview</h1>
      <div style={{ display: "flex", gap: "16px", marginBottom: "24px" }}>
        <KpiCard label="Open incidents" value={openIncidents} />
        <KpiCard label="Critical incidents" value={criticalCount} />
        <KpiCard label="Alerts (last 24h)" value={alertsLast24h} />
        <KpiCard label="Total incidents" value={totalIncidents} />
      </div>

      <div style={{ display: "flex", gap: "24px" }}>
        <div style={{ flex: 1, background: "white", border: "1px solid #e5e7eb", borderRadius: "8px", padding: "16px" }}>
          <h3>Alerts over time</h3>
          <ResponsiveContainer width="100%" height={240}>
            <LineChart data={timeData}>
              <CartesianGrid strokeDasharray="3 3" />
              <XAxis dataKey="time" />
              <YAxis allowDecimals={false} />
              <Tooltip />
              <Line type="monotone" dataKey="count" stroke="#2563eb" />
            </LineChart>
          </ResponsiveContainer>
        </div>

        <div style={{ flex: 1, background: "white", border: "1px solid #e5e7eb", borderRadius: "8px", padding: "16px" }}>
          <h3>Alerts by OWASP category</h3>
          <ResponsiveContainer width="100%" height={240}>
            <BarChart data={owaspData} layout="vertical" margin={{ left: 100 }}>
              <CartesianGrid strokeDasharray="3 3" />
              <XAxis type="number" allowDecimals={false} />
              <YAxis type="category" dataKey="name" width={140} />
              <Tooltip />
              <Bar dataKey="count" fill="#dc2626" />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      <div style={{ marginTop: "24px", background: "white", border: "1px solid #e5e7eb", borderRadius: "8px", padding: "16px" }}>
        <h3>Top attacker IPs</h3>
        <table style={{ width: "100%", borderCollapse: "collapse" }}>
          <thead>
            <tr style={{ textAlign: "left", borderBottom: "1px solid #e5e7eb" }}>
              <th>Source IP</th>
              <th>Alert count</th>
            </tr>
          </thead>
          <tbody>
            {stats.top_source_ips.map((row) => (
              <tr key={row.source_ip} style={{ borderBottom: "1px solid #f3f4f6" }}>
                <td>{row.source_ip}</td>
                <td>{row.alert_count}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
