import { useEffect, useState } from "react";
import { api } from "../api/client";

export default function Rules() {
  const [rules, setRules] = useState([]);
  const [error, setError] = useState(null);

  useEffect(() => {
    api.listRules().then(setRules).catch((e) => setError(e.message));
  }, []);

  if (error) return <p style={{ color: "red" }}>Failed to load: {error}</p>;

  return (
    <div>
      <h1>Rules ({rules.length})</h1>
      <table style={{ width: "100%", borderCollapse: "collapse", background: "white" }}>
        <thead>
          <tr style={{ textAlign: "left", borderBottom: "1px solid #e5e7eb" }}>
            <th style={{ padding: "8px" }}>ID</th>
            <th style={{ padding: "8px" }}>Name</th>
            <th style={{ padding: "8px" }}>OWASP category</th>
            <th style={{ padding: "8px" }}>MITRE technique</th>
            <th style={{ padding: "8px" }}>Severity</th>
          </tr>
        </thead>
        <tbody>
          {rules.map((r) => (
            <tr key={r.id} style={{ borderBottom: "1px solid #f3f4f6" }}>
              <td style={{ padding: "8px" }}>
                <code>{r.id}</code>
              </td>
              <td style={{ padding: "8px" }}>{r.name}</td>
              <td style={{ padding: "8px" }}>{r.owasp_category}</td>
              <td style={{ padding: "8px" }}>{r.mitre_technique}</td>
              <td style={{ padding: "8px" }}>{r.severity}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
