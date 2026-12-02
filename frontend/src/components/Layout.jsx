import { Link } from "react-router-dom";

const links = [
  ["/", "Overview"],
  ["/alerts", "Alerts"],
  ["/iocs", "IoC Explorer"],
  ["/honeypot", "Honeypot Matches"],
  ["/blocks", "Blocks"],
  ["/allowlist", "Allowlist"],
  ["/sources", "Sources"],
  ["/settings", "Settings"],
];

export default function Layout({ children }) {
  return (
    <div className="flex min-h-screen bg-slate-950 text-slate-100">
      <aside className="w-56 shrink-0 border-r border-slate-800 p-4">
        <div className="mb-6 text-lg font-bold">DWIO</div>
        <nav className="flex flex-col gap-1">
          {links.map(([to, label]) => (
            <Link key={to} to={to} className="rounded px-2 py-1 hover:bg-slate-800">
              {label}
            </Link>
          ))}
        </nav>
      </aside>
      <main className="flex-1 p-6">{children}</main>
    </div>
  );
}
