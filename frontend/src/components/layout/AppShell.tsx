import {
  BarChart3,
  FileScan,
  History,
  Languages,
  LayoutDashboard,
  Menu,
  ShieldCheck,
  Smartphone,
  Sparkles,
  X,
} from "lucide-react";
import { useEffect, useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";
import { cn } from "@/lib/utils";

const NAV = [
  { to: "/scan", label: "File Scanner", Icon: FileScan },
  { to: "/dashboard", label: "Dashboard", Icon: LayoutDashboard },
  { to: "/history", label: "Scan History", Icon: History },
  { to: "/sanitize", label: "PDF Sanitizer", Icon: Sparkles },
  { to: "/apk", label: "APK Analysis", Icon: Smartphone },
  { to: "/scam", label: "Scam Detector", Icon: Languages },
  { to: "/models", label: "ML Models", Icon: BarChart3 },
];

export function Logo() {
  return (
    <NavLink to="/scan" className="flex items-center gap-2.5" aria-label="FIleSentinel file scanner">
      <span className="flex size-8 items-center justify-center border border-accent/50 bg-accent/10">
        <ShieldCheck className="size-5 text-accent" aria-hidden />
      </span>
      <span className="text-lg font-semibold tracking-tight text-ink">
        FIleSentinel
      </span>
    </NavLink>
  );
}

export function AppShell() {
  const [open, setOpen] = useState(false);
  const loc = useLocation();
  useEffect(() => setOpen(false), [loc.pathname]);

  return (
    <div className="flex min-h-screen flex-col">
      <header className="sticky top-0 z-30 border-b border-line bg-[#080b11]/95">
        <div className="mx-auto flex h-[58px] max-w-[1440px] items-center justify-between gap-4 px-[30px]">
          <Logo />
          <div className="hidden border border-line bg-[#080b11] px-3 py-2 text-[11px] text-ink-3 md:block">
            Sandbox: active · Static analysis · YARA loaded
          </div>
          <button
            className="p-2 text-ink-2 hover:bg-surface-2 lg:hidden"
            aria-label={open ? "Close menu" : "Open menu"}
            aria-expanded={open}
            onClick={() => setOpen((o) => !o)}
          >
            {open ? <X className="size-5" /> : <Menu className="size-5" />}
          </button>
        </div>
        <nav className="hidden border-t border-line/70 lg:block" aria-label="Main">
          <div className="mx-auto flex h-[43px] max-w-[1440px] items-center gap-1 px-[27px]">
            {NAV.map(({ to, label }) => (
              <NavLink
                key={to}
                to={to}
                className={({ isActive }) =>
                  cn(
                    "flex h-[43px] items-center px-[13px] text-[14px] transition-colors",
                    isActive ? "text-accent" : "text-ink-2 hover:text-ink",
                  )
                }
              >
                {label}
              </NavLink>
            ))}
          </div>
        </nav>
        {open && (
          <nav className="border-t border-line bg-page px-4 py-3 lg:hidden" aria-label="Mobile">
            <div className="grid grid-cols-2 gap-1">
              {NAV.map(({ to, label, Icon }) => (
                <NavLink
                  key={to}
                  to={to}
                  className={({ isActive }) =>
                    cn("flex items-center gap-2 px-3 py-2.5 text-sm", isActive ? "border-l-2 border-accent bg-accent-soft text-accent" : "text-ink-2")
                  }
                >
                  <Icon className="size-4" aria-hidden />
                  {label}
                </NavLink>
              ))}
            </div>
          </nav>
        )}
      </header>
      <main className="mx-auto w-full max-w-[1440px] flex-1 px-[20px] pt-[44px] pb-8">
        <Outlet />
      </main>
      <footer className="border-t border-line/80 py-6 text-center text-xs text-ink-3">
        FIleSentinel performs static analysis only â€” files are never executed. A low-risk result is not a guarantee of safety.
      </footer>
    </div>
  );
}
