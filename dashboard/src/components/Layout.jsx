import { NavLink, Outlet } from "react-router-dom";

const links = [
  { to: "/", label: "Overview" },
  { to: "/incidents", label: "Incidents" },
  { to: "/rules", label: "Rules" },
  { to: "/evaluation", label: "Evaluation" },
];

export default function Layout() {
  return (
    <div style={{ display: "flex", minHeight: "100vh", fontFamily: "sans-serif" }}>
      <nav
        style={{
          width: "180px",
          background: "#111827",
          color: "white",
          padding: "16px 0",
          flexShrink: 0,
        }}
      >
        <div style={{ padding: "0 16px 16px", fontWeight: 700 }}>WebSentinel</div>
        {links.map((l) => (
          <NavLink
            key={l.to}
            to={l.to}
            style={({ isActive }) => ({
              display: "block",
              padding: "10px 16px",
              color: "white",
              textDecoration: "none",
              background: isActive ? "#374151" : "transparent",
            })}
          >
            {l.label}
          </NavLink>
        ))}
      </nav>
      <main style={{ flex: 1, padding: "24px", background: "#f9fafb" }}>
        <Outlet />
      </main>
    </div>
  );
}
