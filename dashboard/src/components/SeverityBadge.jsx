import { severityColor } from "../constants";

export default function SeverityBadge({ severity }) {
  return (
    <span
      style={{
        background: severityColor(severity),
        color: "white",
        borderRadius: "4px",
        padding: "2px 8px",
        fontSize: "0.8rem",
        fontWeight: 600,
        textTransform: "uppercase",
      }}
    >
      {severity}
    </span>
  );
}
