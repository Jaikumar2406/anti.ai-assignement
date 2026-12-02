import { NavLink, useLocation } from "react-router-dom";

const links = [
  ["/dashboard", "Overview"],
  ["/alerts", "Alerts"],
  ["/iocs", "IoC Explorer"],
  ["/honeypot", "Honeypot Matches"],
  ["/blocks", "Blocks"],
  ["/allowlist", "Allowlist"],
  ["/sources", "Sources"],
  ["/settings", "Settings"],
];

export default function Layout({ children }) {
  const location = useLocation();
  return (
    <div className="relative min-h-screen text-slate-100">
      <header className="sticky top-0 z-40 border-b border-white/[0.06] bg-[#030305]/70 backdrop-blur-xl">
        <div className="mx-auto flex max-w-[1440px] flex-wrap items-center gap-x-6 gap-y-3 px-5 py-4">
          <NavLink to="/" className="flex shrink-0 items-center gap-2.5" aria-label="DWIO home">
            <span className="dwio-brand__mark" aria-hidden="true" />
            <span className="text-[15px] font-medium tracking-[0.19em] leading-none">DWIO</span>
          </NavLink>

          <nav className="order-3 flex w-full items-center gap-4 overflow-x-auto pb-1 [scrollbar-width:none] md:order-none md:w-auto md:flex-1 md:overflow-visible md:pb-0 [&::-webkit-scrollbar]:hidden">
            {links.map(([to, label]) => (
              <NavLink
                key={to}
                to={to}
                end={to === "/dashboard"}
                className={({ isActive }) =>
                  "flex shrink-0 items-center gap-2 whitespace-nowrap py-1 text-[11.5px] font-medium transition-colors " +
                  (isActive ? "text-white" : "text-white/50 hover:text-white/90")
                }
              >
                {({ isActive }) => (
                  <>
                    {isActive && <span className="dwio-nav-dot" aria-hidden="true" />}
                    {label}
                  </>
                )}
              </NavLink>
            ))}
          </nav>

          <div className="ml-auto flex shrink-0 items-center gap-2">
            <span className="dwio-pill hidden sm:inline-flex">
              <span className="relative flex h-1.5 w-1.5">
                <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-300 opacity-70" />
                <span className="relative inline-flex h-1.5 w-1.5 rounded-full bg-emerald-300" />
              </span>
              Scheduler live
            </span>
            <span className="dwio-pill">MVP · mock</span>
          </div>
        </div>
      </header>

      <main className="mx-auto w-full max-w-[1440px] px-5 py-8">
        <div key={location.pathname} className="animate-riseIn">
          {children}
        </div>
      </main>
    </div>
  );
}
