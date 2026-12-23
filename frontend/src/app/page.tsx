"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import {
  Activity,
  DollarSign,
  KeyRound,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { actionBadgeClasses, apiFetch } from "@/lib/api";
import type { OverviewStats, ThreatEvent, TimeseriesPoint, TopPolicy } from "@/lib/types";

export default function CommandCenterPage() {
  const [overview, setOverview] = useState<OverviewStats | null>(null);
  const [series, setSeries] = useState<TimeseriesPoint[]>([]);
  const [topPolicies, setTopPolicies] = useState<TopPolicy[]>([]);
  const [threats, setThreats] = useState<ThreatEvent[]>([]);
  const [loading, setLoading] = useState(true);

  async function loadDashboard() {
    setLoading(true);
    try {
      const [ov, ts, tp, tr] = await Promise.all([
        apiFetch<OverviewStats>("/api/v1/analytics/overview"),
        apiFetch<TimeseriesPoint[]>("/api/v1/analytics/timeseries?days=7"),
        apiFetch<TopPolicy[]>("/api/v1/analytics/top-policies"),
        apiFetch<ThreatEvent[]>("/api/v1/analytics/recent-threats?limit=8"),
      ]);
      setOverview(ov);
      setSeries(ts);
      setTopPolicies(tp);
      setThreats(tr);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadDashboard();
  }, []);

  const kpis = [
    {
      label: "Requests Inspected",
      value: overview ? overview.total_requests.toLocaleString() : "—",
      sub: overview ? `Avg ${overview.avg_latency_ms} ms latency` : "Loading...",
      icon: Activity,
      accent: "text-cyan-400",
    },
    {
      label: "Threats Blocked",
      value: overview ? overview.threats_blocked.toLocaleString() : "—",
      sub: "Prompt injections & policy denials",
      icon: ShieldAlert,
      accent: "text-rose-400",
    },
    {
      label: "Secrets & PII Redacted",
      value: overview ? (overview.secrets_redacted + overview.pii_redacted).toLocaleString() : "—",
      sub: overview
        ? `${overview.secrets_redacted} secrets · ${overview.pii_redacted} PII`
        : "Pre-egress sanitization",
      icon: KeyRound,
      accent: "text-amber-300",
    },
    {
      label: "Est. Cost Saved",
      value: overview ? `$${overview.estimated_cost_saved_usd.toFixed(2)}` : "—",
      sub: overview ? `$${overview.total_cost_usd.toFixed(4)} tracked spend` : "Token governance",
      icon: DollarSign,
      accent: "text-emerald-400",
    },
  ];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Security Command Center
          </h1>
          <p className="text-sm text-slate-400 mt-0.5">
            Real-time LLM firewall telemetry, redaction metrics, and cryptographic audit integrity.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <Link
            href="/audit"
            className={`px-3 py-1.5 rounded-full text-xs font-medium flex items-center gap-2 border ${
              overview?.chain_valid === false
                ? "bg-rose-500/15 text-rose-300 border-rose-500/30"
                : "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
            }`}
          >
            {overview?.chain_valid === false ? (
              <ShieldAlert className="h-3.5 w-3.5" />
            ) : (
              <ShieldCheck className="h-3.5 w-3.5" />
            )}
            <span>
              {overview
                ? overview.chain_valid
                  ? `Chain Verified · ${overview.chain_length} blocks`
                  : "Chain Tamper Detected!"
                : "Verifying chain..."}
            </span>
          </Link>

          <button
            onClick={() => void loadDashboard()}
            className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 flex items-center gap-1.5 transition"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>

          <Link
            href="/playground"
            className="px-3.5 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs flex items-center gap-1.5 transition"
          >
            <Terminal className="h-3.5 w-3.5" />
            Open Playground
          </Link>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {kpis.map((kpi) => {
          const Icon = kpi.icon;
          return (
            <div key={kpi.label} className="soc-card p-5 transition">
              <div className="flex items-center justify-between mb-3">
                <span className="text-xs font-medium text-slate-400 uppercase tracking-wider">
                  {kpi.label}
                </span>
                <Icon className={`h-4 w-4 ${kpi.accent}`} />
              </div>
              <div className="text-2xl font-bold text-white tracking-tight">{kpi.value}</div>
              <p className="text-xs text-slate-500 mt-1">{kpi.sub}</p>
            </div>
          );
        })}
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="soc-card p-5 lg:col-span-2">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-semibold text-white">Traffic vs Blocked vs Redacted</h2>
              <p className="text-xs text-slate-400">7-day inspection pipeline telemetry</p>
            </div>
            <Sparkles className="h-4 w-4 text-cyan-400" />
          </div>
          <div className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={series} margin={{ top: 10, right: 12, left: -16, bottom: 0 }}>
                <defs>
                  <linearGradient id="gradAllowed" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#10b981" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#10b981" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="gradRedacted" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#f59e0b" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#f59e0b" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="gradBlocked" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#f43f5e" stopOpacity={0.4} />
                    <stop offset="95%" stopColor="#f43f5e" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="date" stroke="#64748b" fontSize={11} />
                <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#0b1120",
                    borderColor: "#334155",
                    borderRadius: "8px",
                    fontSize: "12px",
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="allowed"
                  stackId="1"
                  stroke="#10b981"
                  fill="url(#gradAllowed)"
                  name="Allowed"
                />
                <Area
                  type="monotone"
                  dataKey="redacted"
                  stackId="1"
                  stroke="#f59e0b"
                  fill="url(#gradRedacted)"
                  name="Redacted"
                />
                <Area
                  type="monotone"
                  dataKey="blocked"
                  stackId="1"
                  stroke="#f43f5e"
                  fill="url(#gradBlocked)"
                  name="Blocked"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="soc-card p-5">
          <div className="mb-4">
            <h2 className="text-sm font-semibold text-white">Top Triggered Policies</h2>
            <p className="text-xs text-slate-400">Most active security guardrails</p>
          </div>
          <div className="h-72">
            {topPolicies.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-slate-500">
                No policy triggers recorded yet.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={topPolicies}
                  layout="vertical"
                  margin={{ top: 4, right: 12, left: 4, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" horizontal={false} />
                  <XAxis type="number" stroke="#64748b" fontSize={11} allowDecimals={false} />
                  <YAxis
                    type="category"
                    dataKey="policy"
                    stroke="#94a3b8"
                    fontSize={10}
                    width={120}
                    tickFormatter={(v: string) => (v.length > 18 ? `${v.slice(0, 18)}…` : v)}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#0b1120",
                      borderColor: "#334155",
                      borderRadius: "8px",
                      fontSize: "12px",
                    }}
                  />
                  <Bar dataKey="count" fill="#22d3ee" radius={[0, 4, 4, 0]} name="Hits" />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>
      </div>

      {/* Recent Threat Feed */}
      <div className="soc-card overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800/80 flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-white">Recent Threat & Redaction Feed</h2>
            <p className="text-xs text-slate-400">
              Latest intercepted payloads (raw secrets are never stored)
            </p>
          </div>
          <Link href="/audit" className="text-xs text-cyan-400 hover:text-cyan-300 font-medium">
            View full ledger →
          </Link>
        </div>

        <div className="divide-y divide-slate-800/60">
          {threats.length === 0 ? (
            <div className="p-6 text-center text-xs text-slate-500">
              No threats or redactions recorded yet. Try the Firewall Playground!
            </div>
          ) : (
            threats.map((event) => (
              <div
                key={event.id}
                className="px-5 py-3.5 flex flex-wrap items-center gap-4 hover:bg-slate-800/30 transition"
              >
                <span
                  className={`px-2 py-0.5 rounded-md text-[11px] font-mono font-semibold ${actionBadgeClasses(
                    event.action_taken
                  )}`}
                >
                  {event.action_taken}
                </span>
                <span className="font-mono text-xs text-slate-400 w-16">
                  Risk {event.risk_score}
                </span>
                <div className="flex-1 min-w-[200px]">
                  <p className="text-xs text-slate-200 font-mono truncate">
                    {event.redacted_prompt || "—"}
                  </p>
                  <p className="text-[11px] text-slate-500 mt-0.5">
                    {event.model || "unknown"} ·{" "}
                    {event.triggered_policies.length > 0
                      ? event.triggered_policies.join(", ")
                      : "Policy match"}
                  </p>
                </div>
                <span className="text-[11px] text-slate-500 font-mono">
                  #{event.sequence_number}
                </span>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
