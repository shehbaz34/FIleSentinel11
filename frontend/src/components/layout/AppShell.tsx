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
  { to: "/scan", label: "Scanner", Icon: FileScan },
  { to: "/dashboard", label: "Dashboard", Icon: LayoutDashboard },
  { to: "/history", label: "History", Icon: History },
  { to: "/sanitize", label: "PDF Sanitizer", Icon: Sparkles },
  { to: "/apk", label: "APK Analysis", Icon: Smartphone },
  { to: "/scam", label: "Scam Detector", Icon: Languages },
  { to: "/models", label: "Models", Icon: BarChart3 },
];

export function Logo() {
  return (
    <NavLink to="/" className="flex items-center gap-2.5" aria-label="FileGuard AI home">
      <span className="flex size-9 items-center justify-center rounded-xl border border-accent/40 bg-gradient-to-br from-accent/30 to-accent/5">
        <ShieldCheck className="size-5 text-accent" aria-hidden />
      </span>
      <span className="text-lg font-semibold tracking-tight text-ink">
        FileGuard <span className="text-accent">AI</span>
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
      <header className="sticky top-0 z-30 border-b border-line/80 bg-page/80 backdrop-blur-md">
        <div className="mx-auto flex h-16 max-w-7xl items-center justify-between gap-4 px-4 sm:px-6">
          <Logo />
          <nav className="hidden items-center gap-1 lg:flex" aria-label="Main">
            {NAV.map(({ to, label, Icon }) => (
              <NavLink
                key={to}
                to={to}
                className={({ isActive }) =>
                  cn(
                    "flex items-center gap-1.5 rounded-lg px-3 py-2 text-sm font-medium transition-colors",
                    isActive ? "bg-surface-3 text-ink" : "text-ink-2 hover:bg-surface-2 hover:text-ink",
                  )
                }
              >
                <Icon className="size-4" aria-hidden />
                {label}
              </NavLink>
            ))}
          </nav>
          <button
            className="rounded-lg p-2 text-ink-2 hover:bg-surface-2 lg:hidden"
            aria-label={open ? "Close menu" : "Open menu"}
            aria-expanded={open}
            onClick={() => setOpen((o) => !o)}
          >
            {open ? <X className="size-5" /> : <Menu className="size-5" />}
          </button>
        </div>
        {open && (
          <nav className="border-t border-line bg-page px-4 py-3 lg:hidden" aria-label="Mobile">
            <div className="grid grid-cols-2 gap-1">
              {NAV.map(({ to, label, Icon }) => (
                <NavLink
                  key={to}
                  to={to}
                  className={({ isActive }) =>
                    cn("flex items-center gap-2 rounded-lg px-3 py-2.5 text-sm", isActive ? "bg-surface-3 text-ink" : "text-ink-2")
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
      <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-8 sm:px-6">
        <Outlet />
      </main>
      <footer className="border-t border-line/80 py-6 text-center text-xs text-ink-3">
        FileGuard AI performs static analysis only — files are never executed. A low-risk result is not a guarantee of safety.
      </footer>
    </div>
  );
}
