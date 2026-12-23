"use client";

import React, { createContext, useContext, useEffect, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  Eye,
  EyeOff,
  FileSearch,
  KeyRound,
  Lock,
  LogOut,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Terminal,
} from "lucide-react";
import { apiFetch, clearSession, getStoredToken, getStoredUser, setSession } from "@/lib/api";
import type { User } from "@/lib/types";

interface AuthContextValue {
  user: User | null;
  ready: boolean;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue>({
  user: null,
  ready: false,
  logout: async () => {},
});

export function useAuth() {
  return useContext(AuthContext);
}

const NAV_ITEMS = [
  { href: "/", label: "Command Center", icon: Activity },
  { href: "/playground", label: "Firewall Playground", icon: Terminal },
  { href: "/policies", label: "Policy Engine", icon: Sliders },
  { href: "/keys", label: "Teams & Virtual Keys", icon: KeyRound },
  { href: "/audit", label: "Audit Ledger", icon: FileSearch },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const [user, setUser] = useState<User | null>(null);
  const [ready, setReady] = useState(false);

  // Login modal form state
  const [email, setEmail] = useState("admin@promptshield.dev");
  const [password, setPassword] = useState("PromptShield!Demo2026");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    const token = getStoredToken();
    const cached = getStoredUser<User>();
    if (token && cached) {
      setUser(cached);
    }
    setReady(true);
  }, []);

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const data = await apiFetch<{ access_token: string; user: User }>("/api/v1/auth/login", {
        method: "POST",
        body: JSON.stringify({ email, password }),
      });
      setSession(data.access_token, data.user);
      setUser(data.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Login failed");
    } finally {
      setLoading(false);
    }
  }

  async function logout() {
    try {
      await apiFetch("/api/v1/auth/logout", { method: "POST" });
    } catch {
      // ignore network error on logout
    }
    clearSession();
    setUser(null);
  }

  if (!ready) {
    return (
      <div className="min-h-screen bg-obsidian flex items-center justify-center text-slate-400">
        Initializing PromptShield Control Plane...
      </div>
    );
  }

  if (!user) {
    return (
      <div className="min-h-screen bg-obsidian soc-grid-bg flex items-center justify-center p-4">
        <div className="w-full max-w-md soc-card p-8 shadow-2xl shadow-cyan-950/20">
          <div className="flex items-center gap-3 mb-6">
            <div className="h-10 w-10 rounded-lg bg-gradient-to-br from-cyan-500 to-emerald-500 flex items-center justify-center text-slate-950 shadow-lg shadow-cyan-500/20">
              <ShieldCheck className="h-6 w-6" />
            </div>
            <div>
              <h1 className="text-xl font-semibold tracking-tight text-white">PromptShield</h1>
              <p className="text-xs text-slate-400">Enterprise LLM Security Gateway</p>
            </div>
          </div>

          <form onSubmit={handleLogin} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Work Email</label>
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
                className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-sm text-white focus:outline-none focus:border-cyan-500"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Password</label>
              <div className="relative">
                <input
                  type={showPassword ? "text" : "password"}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                  className="w-full rounded-lg bg-slate-950 border border-slate-700 pl-3 pr-10 py-2 text-sm text-white focus:outline-none focus:border-cyan-500"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((prev) => !prev)}
                  aria-label={showPassword ? "Hide password" : "Show password"}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200 transition"
                >
                  {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>

            {error && (
              <div className="rounded-lg bg-rose-500/10 border border-rose-500/30 px-3 py-2 text-xs text-rose-300 flex items-center gap-2">
                <ShieldAlert className="h-4 w-4 shrink-0" />
                <span>{error}</span>
              </div>
            )}

            <button
              type="submit"
              disabled={loading}
              className="w-full rounded-lg bg-gradient-to-r from-cyan-500 to-emerald-500 hover:from-cyan-400 hover:to-emerald-400 text-slate-950 font-semibold py-2.5 text-sm transition disabled:opacity-60"
            >
              {loading ? "Authenticating..." : "Sign in to Control Plane"}
            </button>
          </form>

          <div className="mt-6 rounded-lg bg-slate-950/70 border border-slate-800 p-3 text-xs text-slate-400 space-y-1">
            <div className="flex items-center gap-1.5 text-slate-300 font-medium">
              <Lock className="h-3.5 w-3.5 text-cyan-400" />
              Seeded Demo Credentials
            </div>
            <p className="font-mono text-[11px] text-slate-400">
              admin@promptshield.dev / PromptShield!Demo2026
            </p>
            <p className="text-[11px] text-slate-500">
              Run <code className="text-cyan-400">python -m app.seed</code> in backend/ first.
            </p>
          </div>
        </div>
      </div>
    );
  }

  return (
    <AuthContext.Provider value={{ user, ready, logout }}>
      <div className="min-h-screen bg-obsidian flex text-slate-100">
        {/* Sidebar */}
        <aside className="w-64 shrink-0 bg-surface border-r border-slate-800/80 flex flex-col justify-between">
          <div>
            <div className="h-16 px-5 border-b border-slate-800/80 flex items-center gap-3">
              <div className="h-8 w-8 rounded-lg bg-gradient-to-br from-cyan-500 to-emerald-500 flex items-center justify-center text-slate-950">
                <Shield className="h-5 w-5" />
              </div>
              <div>
                <div className="font-semibold text-sm tracking-tight text-white">PromptShield</div>
                <div className="text-[10px] uppercase tracking-wider text-cyan-400 font-mono">
                  LLM Firewall v0.1
                </div>
              </div>
            </div>

            <nav className="p-3 space-y-1">
              {NAV_ITEMS.map((item) => {
                const active =
                  item.href === "/" ? pathname === "/" : pathname.startsWith(item.href);
                const Icon = item.icon;
                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    className={`flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition ${
                      active
                        ? "bg-cyan-500/10 text-cyan-300 border border-cyan-500/25"
                        : "text-slate-400 hover:text-slate-100 hover:bg-slate-800/60 border border-transparent"
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" />
                    <span>{item.label}</span>
                  </Link>
                );
              })}
            </nav>
          </div>

          <div className="p-4 border-t border-slate-800/80 space-y-3">
            <div className="rounded-lg bg-emerald-500/10 border border-emerald-500/20 px-3 py-2 flex items-center gap-2 text-xs text-emerald-300">
              <span className="h-2 w-2 rounded-full bg-emerald-400 animate-pulse" />
              <span>Gateway Online</span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <div className="min-w-0">
                <p className="text-xs font-medium text-white truncate">{user.full_name}</p>
                <p className="text-[11px] text-slate-400 truncate font-mono">{user.role}</p>
              </div>
              <button
                onClick={logout}
                title="Sign out"
                className="p-1.5 rounded-md text-slate-400 hover:text-rose-400 hover:bg-slate-800 transition"
              >
                <LogOut className="h-4 w-4" />
              </button>
            </div>
          </div>
        </aside>

        {/* Main Content */}
        <main className="flex-1 min-w-0 overflow-y-auto soc-grid-bg">
          <div className="max-w-7xl mx-auto p-6 lg:p-8">{children}</div>
        </main>
      </div>
    </AuthContext.Provider>
  );
}
