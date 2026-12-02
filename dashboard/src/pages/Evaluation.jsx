import { useEffect, useState } from "react";
import { api } from "../api/client";

function fmt(x) {
  return x === null || x === undefined ? "n/a" : x.toFixed(2);
}

export default function Evaluation() {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    api.getEvaluation().then(setData).catch((e) => setError(e.message));
  }, []);

  if (error) return <p style={{ color: "red" }}>Failed to load: {error}</p>;
  if (!data) return <p>Loading...</p>;

  return (
    <div>
      <h1>Evaluation</h1>
      <p>
        Computed fresh from the real database against <code>data/ground_truth.jsonl</code> (Phase 6).
      </p>

      <div style={{ background: "white", border: "1px solid #e5e7eb", borderRadius: "8px", padding: "16px", marginBottom: "16px" }}>
        <h3>Overall (request-level)</h3>
        <p>
          Precision <strong>{fmt(data.overall.precision)}</strong> &nbsp; Recall{" "}
          <strong>{fmt(data.overall.recall)}</strong> &nbsp; FPR <strong>{fmt(data.overall.fpr)}</strong>
          <br />
          TP {data.overall.tp} / FP {data.overall.fp} / FN {data.overall.fn} / TN {data.overall.tn}
        </p>
        <p style={{ color: "#6b7280", fontSize: "0.85rem" }}>
          {data.counts.attack_events} attack-window requests, {data.counts.benign_events} benign requests,{" "}
          {data.counts.excluded_events} excluded (manual test traffic).
        </p>
      </div>

      <div style={{ background: "white", border: "1px solid #e5e7eb", borderRadius: "8px", padding: "16px", marginBottom: "16px" }}>
        <h3>Per-rule / per-detector</h3>
        <table style={{ width: "100%", borderCollapse: "collapse" }}>
          <thead>
            <tr style={{ textAlign: "left", borderBottom: "1px solid #e5e7eb" }}>
              <th>Rule</th>
              <th>Precision</th>
              <th>Recall</th>
              <th>FPR</th>
              <th>TP</th>
              <th>FP</th>
              <th>FN</th>
            </tr>
          </thead>
          <tbody>
            {data.per_rule.map((r) => (
              <tr key={r.rule_id} style={{ borderBottom: "1px solid #f3f4f6" }}>
                <td>
                  <code>{r.rule_id}</code>
                </td>
                <td>{fmt(r.precision)}</td>
                <td>{fmt(r.recall)}</td>
                <td>{fmt(r.fpr)}</td>
                <td>{r.tp}</td>
                <td>{r.fp}</td>
                <td>{r.fn}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div style={{ background: "white", border: "1px solid #e5e7eb", borderRadius: "8px", padding: "16px" }}>
        <h3>Incident-level: Phase 2 attack types vs. OWASP tagging</h3>
        <table style={{ width: "100%", borderCollapse: "collapse" }}>
          <thead>
            <tr style={{ textAlign: "left", borderBottom: "1px solid #e5e7eb" }}>
              <th>Attack type</th>
              <th>Expected OWASP</th>
              <th>Correct?</th>
              <th>Rules fired</th>
            </tr>
          </thead>
          <tbody>
            {data.incident_level.map((row) => (
              <tr key={row.attack_type} style={{ borderBottom: "1px solid #f3f4f6" }}>
                <td>{row.attack_type}</td>
                <td>{row.expected_owasp.join(", ")}</td>
                <td>{row.correct ? "✅" : "❌"}</td>
                <td style={{ fontSize: "0.8rem" }}>{row.rules_fired.join(", ")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <p style={{ marginTop: "16px" }}>
        Full write-up with methodology notes: <code>docs/evaluation.md</code>.
      </p>
    </div>
  );
}
