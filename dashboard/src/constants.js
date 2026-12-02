// Single source of truth for severity -> color and OWASP category -> short label,
// so KPI cards, badges, and charts all stay consistent (Phase 5 Task 3).

export const SEVERITY_COLORS = {
  critical: "#dc2626", // red
  high: "#ea580c", // orange
  medium: "#ca8a04", // yellow
  low: "#2563eb", // blue
};

export const SEVERITY_ORDER = ["low", "medium", "high", "critical"];

export const OWASP_SHORT_LABELS = {
  "A01:2021 - Broken Access Control": "A01 Access Control",
  "A02:2021 - Cryptographic Failures": "A02 Crypto Failures",
  "A03:2021 - Injection": "A03 Injection",
  "A04:2021 - Insecure Design": "A04 Insecure Design",
  "A05:2021 - Security Misconfiguration": "A05 Misconfiguration",
  "A06:2021 - Vulnerable and Outdated Components": "A06 Outdated Components",
  "A07:2021 - Identification and Authentication Failures": "A07 Auth Failures",
  "A08:2021 - Software and Data Integrity Failures": "A08 Integrity Failures",
  "A09:2021 - Security Logging and Monitoring Failures": "A09 Logging Failures",
  "A10:2021 - Server-Side Request Forgery (SSRF)": "A10 SSRF",
};

export function owaspShortLabel(category) {
  return OWASP_SHORT_LABELS[category] || category;
}

export function severityColor(severity) {
  return SEVERITY_COLORS[severity] || "#6b7280";
}
