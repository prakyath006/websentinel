import { useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { api } from "../api/client";
import SeverityBadge from "../components/SeverityBadge";

function AlertRow({ alert }) {
  const [open, setOpen] = useState(false);
  const ev = alert.evidence || {};
  return (
    <div style={{ borderBottom: "1px solid #f3f4f6", padding: "8px 0" }}>
      <div style={{ cursor: "pointer" }} onClick={() => setOpen(!open)}>
        <strong>{new Date(alert.request_event?.time).toLocaleString()}</strong> — {alert.rule_name}{" "}
        <span style={{ color: "#6b7280" }}>
          ({alert.owasp_category} / {alert.mitre_technique}, stage={alert.stage || "unclassified"})
        </span>
      </div>
      {open && (
        <div style={{ background: "#f9fafb", padding: "8px", marginTop: "4px", fontFamily: "monospace", fontSize: "0.85rem" }}>
          <div>
            Request: {alert.request_event?.method} {alert.request_event?.uri} -&gt; {alert.request_event?.status}
          </div>
          {"original_value" in ev ? (
            <>
              <div>Field: {ev.field}</div>
              <div>Original: {ev.original_value}</div>
              <div>Normalized: {ev.normalized_value}</div>
            </>
          ) : (
            <div>Evidence: {JSON.stringify(ev)}</div>
          )}
          {alert.request_event?.request_body_redacted && (
            <div>
              Request body (redacted): {JSON.stringify(alert.request_event.request_body_redacted)}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export default function IncidentDetail() {
  const { id } = useParams();
  const [incident, setIncident] = useState(null);
  const [notes, setNotes] = useState("");
  const [status, setStatus] = useState("");
  const [error, setError] = useState(null);
  const [saveMsg, setSaveMsg] = useState("");

  function load() {
    api
      .getIncident(id)
      .then((data) => {
        setIncident(data);
        setStatus(data.status);
      })
      .catch((e) => setError(e.message));
  }

  useEffect(load, [id]);

  function save() {
    const body = { status };
    if (notes) body.notes = notes;
    api.patchIncident(id, body).then(() => {
      setSaveMsg("Saved.");
      setNotes("");
      load();
    });
  }

  if (error) return <p style={{ color: "red" }}>Failed to load: {error}</p>;
  if (!incident) return <p>Loading...</p>;

  return (
    <div>
      <h1>
        Incident #{incident.id} — {incident.source_ip} <SeverityBadge severity={incident.severity} />
      </h1>
      <p>
        <strong>Reason:</strong> {incident.severity_reason}
      </p>
      <p>
        <strong>Status:</strong> {incident.status} &nbsp; <strong>Window:</strong>{" "}
        {new Date(incident.first_seen).toLocaleString()} .. {new Date(incident.last_seen).toLocaleString()}
      </p>
      <p>
        <strong>Stages:</strong>{" "}
        {incident.attack_stages.map((s) => (
          <span key={s} style={{ background: "#e5e7eb", borderRadius: "10px", padding: "2px 8px", marginRight: "4px" }}>
            {s}
          </span>
        ))}
      </p>

      <div style={{ margin: "16px 0" }}>
        <a href={api.getReportUrl(incident.id, "md")} target="_blank" rel="noreferrer">
          <button>Download report (Markdown)</button>
        </a>{" "}
        <a href={api.getReportUrl(incident.id, "html")} target="_blank" rel="noreferrer">
          <button>Download report (HTML)</button>
        </a>
      </div>

      <div style={{ background: "white", border: "1px solid #e5e7eb", borderRadius: "8px", padding: "16px", marginBottom: "16px" }}>
        <h3>Triage</h3>
        <label>
          Status:{" "}
          <select value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="open">open</option>
            <option value="investigating">investigating</option>
            <option value="escalated">escalated</option>
            <option value="resolved">resolved</option>
            <option value="false_positive">false_positive</option>
          </select>
        </label>
        <br />
        <br />
        <textarea
          placeholder="Add a note..."
          value={notes}
          onChange={(e) => setNotes(e.target.value)}
          style={{ width: "100%", minHeight: "60px" }}
        />
        <br />
        <button onClick={save}>Save</button> {saveMsg}
        {incident.notes && (
          <pre style={{ whiteSpace: "pre-wrap", marginTop: "8px", fontSize: "0.85rem" }}>{incident.notes}</pre>
        )}
      </div>

      <div style={{ background: "white", border: "1px solid #e5e7eb", borderRadius: "8px", padding: "16px" }}>
        <h3>Timeline ({incident.alerts.length} alerts)</h3>
        {/* shortcut: capped at 200 rows so very large incidents (e.g. 1900+ alerts from
            one scan) don't stall the browser; use the downloadable report for the full list. */}
        {incident.alerts.slice(0, 200).map((a) => (
          <AlertRow key={a.id} alert={a} />
        ))}
        {incident.alerts.length > 200 && (
          <p style={{ color: "#6b7280" }}>
            Showing first 200 of {incident.alerts.length} alerts. Download the report for the full list.
          </p>
        )}
      </div>
    </div>
  );
}
