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

  // Auth modal form state
  const [authMode, setAuthMode] = useState<"login" | "register">("login");
  const [fullName, setFullName] = useState("");
  const [orgName, setOrgName] = useState("Acme Cyber Corp");
  const [role, setRole] = useState<"admin" | "security_analyst" | "developer">("admin");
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

  function switchAuthMode(mode: "login" | "register") {
    setAuthMode(mode);
    setError(null);
    if (mode === "register" && email === "admin@promptshield.dev") {
      setEmail("");
      setPassword("");
    } else if (mode === "login" && !email) {
      setEmail("admin@promptshield.dev");
      setPassword("PromptShield!Demo2026");
    }
  }

  async function handleAuthSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const endpoint =
        authMode === "login" ? "/api/v1/auth/login" : "/api/v1/auth/register";
      const payload =
        authMode === "login"
          ? { email, password }
          : {
              email,
              password,
              full_name: fullName,
              organization_name: orgName,
              role,
            };
      const data = await apiFetch<{ access_token: string; user: User }>(endpoint, {
        method: "POST",
        body: JSON.stringify(payload),
      });
      setSession(data.access_token, data.user);
      setUser(data.user);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : authMode === "login"
            ? "Login failed"
            : "Registration failed"
      );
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

          <div className="grid grid-cols-2 rounded-lg bg-slate-950 border border-slate-800 p-1 mb-5">
            <button
              type="button"
              onClick={() => switchAuthMode("login")}
              className={`py-1.5 rounded-md text-xs font-medium transition ${
                authMode === "login"
                  ? "bg-cyan-500/15 text-cyan-300 border border-cyan-500/30"
                  : "text-slate-400 hover:text-slate-200 border border-transparent"
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => switchAuthMode("register")}
              className={`py-1.5 rounded-md text-xs font-medium transition ${
                authMode === "register"
                  ? "bg-cyan-500/15 text-cyan-300 border border-cyan-500/30"
                  : "text-slate-400 hover:text-slate-200 border border-transparent"
              }`}
            >
              Create Account
            </button>
          </div>

          <form onSubmit={handleAuthSubmit} className="space-y-4">
            {authMode === "register" && (
              <>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">
                    Full Name
                  </label>
                  <input
                    type="text"
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Lokesh Yadav"
                    minLength={2}
                    required
                    className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-sm text-white focus:outline-none focus:border-cyan-500"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">
                    Organization Name
                  </label>
                  <input
                    type="text"
                    value={orgName}
                    onChange={(e) => setOrgName(e.target.value)}
                    placeholder="Your Company or Workspace"
                    minLength={2}
                    required
                    className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-sm text-white focus:outline-none focus:border-cyan-500"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">
                    Role
                  </label>
                  <select
                    value={role}
                    onChange={(e) =>
                      setRole(e.target.value as "admin" | "security_analyst" | "developer")
                    }
                    className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-sm text-white focus:outline-none focus:border-cyan-500"
                  >
                    <option value="admin">Admin (Full Control)</option>
                    <option value="security_analyst">Security Analyst (Policies, Keys & Audit)</option>
                    <option value="developer">Developer (Playground & Read-Only)</option>
                  </select>
                  <p className="text-[11px] text-slate-500 mt-1">
                    New orgs use your selected role; existing orgs auto-assign Developer.
                  </p>
                </div>
              </>
            )}
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Work Email</label>
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@company.com"
                required
                className="w-full rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-sm text-white focus:outline-none focus:border-cyan-500"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">
                Password{" "}
                {authMode === "register" && (
                  <span className="text-slate-500 font-normal">(min 10 chars)</span>
                )}
              </label>
              <div className="relative">
                <input
                  type={showPassword ? "text" : "password"}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  minLength={authMode === "register" ? 10 : 1}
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
              {loading
                ? authMode === "login"
                  ? "Authenticating..."
                  : "Creating Account..."
                : authMode === "login"
                  ? "Sign in to Control Plane"
                  : "Create Account & Sign In"}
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
