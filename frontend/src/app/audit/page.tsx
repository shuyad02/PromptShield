"use client";

import React, { useEffect, useState } from "react";
import { Download, RotateCcw, Search, ShieldAlert, ShieldCheck, Wrench, X } from "lucide-react";
import { actionBadgeClasses, API_BASE, apiFetch, getStoredToken } from "@/lib/api";
import type { AuditLogItem, ChainVerification } from "@/lib/types";

export default function AuditExplorerPage() {
  const [logs, setLogs] = useState<AuditLogItem[]>([]);
  const [total, setTotal] = useState(0);
  const [query, setQuery] = useState("");
  const [actionFilter, setActionFilter] = useState("");
  const [verification, setVerification] = useState<ChainVerification | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [demoNotice, setDemoNotice] = useState<string | null>(null);
  const [isTamperedDemo, setIsTamperedDemo] = useState(false);
  const [selected, setSelected] = useState<AuditLogItem | null>(null);

  async function loadLogs() {
    const params = new URLSearchParams({ limit: "60" });
    if (query.trim()) params.set("q", query.trim());
    if (actionFilter) params.set("action", actionFilter);
    const data = await apiFetch<{ total: number; items: AuditLogItem[] }>(
      `/api/v1/audit/logs?${params.toString()}`
    );
    setLogs(data.items);
    setTotal(data.total);
  }

  useEffect(() => {
    void loadLogs();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [actionFilter]);

  async function handleVerify() {
    setVerifying(true);
    try {
      const res = await apiFetch<ChainVerification>("/api/v1/audit/verify");
      setVerification(res);
    } finally {
      setVerifying(false);
    }
  }

  async function handleSimulateTamper() {
    try {
      const res = await apiFetch<{ message: string }>("/api/v1/audit/demo/tamper", {
        method: "POST",
      });
      setDemoNotice(res.message);
      setIsTamperedDemo(true);
      await loadLogs();
    } catch (err) {
      setDemoNotice(err instanceof Error ? err.message : "Tamper demo failed");
    }
  }

  async function handleRestoreDemo() {
    try {
      const res = await apiFetch<{ message: string }>("/api/v1/audit/demo/restore", {
        method: "POST",
      });
      setDemoNotice(res.message);
      setIsTamperedDemo(false);
      await loadLogs();
      await handleVerify();
    } catch (err) {
      setDemoNotice(err instanceof Error ? err.message : "Restore failed");
    }
  }

  async function handleExport(format: "csv" | "json") {
    const token = getStoredToken();
    const resp = await fetch(`${API_BASE}/api/v1/audit/export?format=${format}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      credentials: "include",
    });
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `promptshield-audit.${format}`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Tamper-Evident Audit Ledger
          </h1>
          <p className="text-sm text-slate-400 mt-0.5">
            Append-only SHA-256 hash-chained records ({total} events).
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            onClick={() => void handleExport("csv")}
            className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 flex items-center gap-1.5"
          >
            <Download className="h-3.5 w-3.5" />
            CSV
          </button>
          <button
            onClick={() => void handleExport("json")}
            className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 flex items-center gap-1.5"
          >
            <Download className="h-3.5 w-3.5" />
            JSON
          </button>
          {isTamperedDemo ? (
            <button
              onClick={() => void handleRestoreDemo()}
              className="px-3 py-2 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/35 text-xs text-amber-300 flex items-center gap-1.5"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Restore Demo Row
            </button>
          ) : (
            <button
              onClick={() => void handleSimulateTamper()}
              className="px-3 py-2 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/30 text-xs text-rose-300 flex items-center gap-1.5"
              title="Non-production demo: alters a row in SQL to test chain verification"
            >
              <Wrench className="h-3.5 w-3.5" />
              Simulate Tamper
            </button>
          )}
          <button
            onClick={() => void handleVerify()}
            disabled={verifying}
            className="px-4 py-2 rounded-lg bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 text-slate-950 font-semibold text-xs flex items-center gap-1.5 transition"
          >
            <ShieldCheck className="h-4 w-4" />
            {verifying ? "Replaying Chain..." : "Verify Hash Chain Integrity"}
          </button>
        </div>
      </div>

      {/* Demo Notice */}
      {demoNotice && (
        <div className="rounded-lg bg-amber-500/10 border border-amber-500/30 px-4 py-2.5 text-xs text-amber-200">
          {demoNotice}
        </div>
      )}

      {/* Verification Banner */}
      {verification && (
        <div
          className={`rounded-xl p-4 border flex items-start gap-3 text-xs ${
            verification.valid
              ? "bg-emerald-500/10 border-emerald-500/35 text-emerald-200"
              : "bg-rose-500/15 border-rose-500/40 text-rose-200"
          }`}
        >
          {verification.valid ? (
            <ShieldCheck className="h-5 w-5 text-emerald-400 shrink-0" />
          ) : (
            <ShieldAlert className="h-5 w-5 text-rose-400 shrink-0" />
          )}
          <div className="space-y-1">
            <p className="font-semibold">
              {verification.valid
                ? `Integrity Verified — ${verification.checked_entries} hash-chained blocks intact`
                : `TAMPERING DETECTED at sequence #${verification.tampered_sequence_number}`}
            </p>
            {verification.valid ? (
              <p className="font-mono text-[11px] text-emerald-300/80 break-all">
                Tip Hash: {verification.last_hash}
              </p>
            ) : (
              <p className="font-mono text-[11px] text-rose-300">
                Record ID: {verification.tampered_record_id} — {verification.reason}
              </p>
            )}
          </div>
        </div>
      )}

      {/* Search & Filter */}
      <div className="flex flex-wrap gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="h-4 w-4 text-slate-500 absolute left-3 top-2.5" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && void loadLogs()}
            placeholder="Search redacted prompts, request ID, or model..."
            className="w-full pl-9 pr-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-white focus:outline-none focus:border-cyan-500"
          />
        </div>
        <select
          value={actionFilter}
          onChange={(e) => setActionFilter(e.target.value)}
          className="rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-white"
        >
          <option value="">All Actions</option>
          <option value="BLOCK">BLOCK</option>
          <option value="REDACT">REDACT</option>
          <option value="WARN_AND_LOG">WARN_AND_LOG</option>
          <option value="ALLOW">ALLOW</option>
        </select>
        <button
          onClick={() => void loadLogs()}
          className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-white"
        >
          Apply
        </button>
      </div>

      {/* Audit Table */}
      <div className="soc-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-900/70 text-slate-400 uppercase text-[11px] tracking-wider border-b border-slate-800">
              <tr>
                <th className="px-4 py-3">Seq</th>
                <th className="px-4 py-3">Action</th>
                <th className="px-4 py-3">Risk</th>
                <th className="px-4 py-3">Model</th>
                <th className="px-4 py-3">Redacted Prompt</th>
                <th className="px-4 py-3">Entry Hash</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {logs.map((row) => (
                <tr
                  key={row.id}
                  onClick={() => setSelected(row)}
                  className="hover:bg-slate-800/35 cursor-pointer transition"
                >
                  <td className="px-4 py-3 font-mono text-slate-400">#{row.sequence_number}</td>
                  <td className="px-4 py-3">
                    <span
                      className={`px-2 py-0.5 rounded-md font-mono font-semibold text-[11px] ${actionBadgeClasses(
                        row.action_taken
                      )}`}
                    >
                      {row.action_taken}
                    </span>
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-200">{row.risk_score}</td>
                  <td className="px-4 py-3 font-mono text-slate-400">{row.model || "—"}</td>
                  <td className="px-4 py-3 font-mono text-slate-300 max-w-xs truncate">
                    {row.redacted_prompt || "—"}
                  </td>
                  <td className="px-4 py-3 font-mono text-cyan-400">
                    {row.entry_hash.slice(0, 12)}…
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Inspection Drawer */}
      {selected && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm flex justify-end z-50">
          <div className="w-full max-w-lg bg-surface border-l border-slate-700 h-full overflow-y-auto p-6 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-base font-semibold text-white">
                Audit Block #{selected.sequence_number}
              </h2>
              <button
                onClick={() => setSelected(null)}
                className="p-1.5 rounded-md text-slate-400 hover:bg-slate-800"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-3 text-xs">
              <div className="rounded-lg bg-slate-950 border border-slate-800 p-3 space-y-1.5 font-mono">
                <p className="text-slate-400">ID: <span className="text-slate-200">{selected.id}</span></p>
                <p className="text-slate-400">Request ID: <span className="text-slate-200">{selected.request_id}</span></p>
                <p className="text-slate-400">Latency: <span className="text-slate-200">{selected.latency_ms} ms</span></p>
                <p className="text-slate-400">Cost: <span className="text-slate-200">${selected.estimated_cost_usd.toFixed(6)}</span></p>
              </div>

              <div>
                <h3 className="text-[11px] uppercase text-slate-400 font-semibold mb-1">
                  Redacted Payload
                </h3>
                <div className="rounded-lg bg-slate-950 border border-slate-800 p-3 font-mono text-emerald-300 whitespace-pre-wrap">
                  {selected.redacted_prompt || "—"}
                </div>
              </div>

              <div>
                <h3 className="text-[11px] uppercase text-slate-400 font-semibold mb-1">
                  SHA-256 Chain Linkage
                </h3>
                <div className="rounded-lg bg-slate-950 border border-slate-800 p-3 font-mono text-[11px] space-y-2 break-all">
                  <div>
                    <span className="text-slate-500">prev_hash:</span>
                    <p className="text-slate-300">{selected.prev_hash}</p>
                  </div>
                  <div>
                    <span className="text-slate-500">entry_hash:</span>
                    <p className="text-cyan-400">{selected.entry_hash}</p>
                  </div>
                </div>
              </div>

              <div>
                <h3 className="text-[11px] uppercase text-slate-400 font-semibold mb-1">
                  Findings Summary
                </h3>
                <pre className="rounded-lg bg-slate-950 border border-slate-800 p-3 font-mono text-[11px] text-slate-300 overflow-x-auto">
                  {JSON.stringify(selected.findings_summary, null, 2)}
                </pre>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
