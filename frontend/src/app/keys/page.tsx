"use client";

import React, { useEffect, useState } from "react";
import { Check, Code2, Copy, KeyRound, Plus, ShieldOff } from "lucide-react";
import { API_BASE, apiFetch } from "@/lib/api";
import type { Team, TeamUsage, VirtualKey } from "@/lib/types";

export default function KeysPage() {
  const [teams, setTeams] = useState<Team[]>([]);
  const [usage, setUsage] = useState<TeamUsage[]>([]);
  const [keys, setKeys] = useState<VirtualKey[]>([]);
  const [keyName, setKeyName] = useState("");
  const [selectedTeamId, setSelectedTeamId] = useState("");
  const [rpmLimit, setRpmLimit] = useState(60);
  const [budgetUsd, setBudgetUsd] = useState(250);
  const [newlyIssuedKey, setNewlyIssuedKey] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [snippetTab, setSnippetTab] = useState<"curl" | "python" | "node">("curl");
  const [snippetCopied, setSnippetCopied] = useState(false);

  async function loadAll() {
    const [t, u, k] = await Promise.all([
      apiFetch<Team[]>("/api/v1/teams"),
      apiFetch<TeamUsage[]>("/api/v1/analytics/usage-by-team"),
      apiFetch<VirtualKey[]>("/api/v1/keys?include_revoked=true"),
    ]);
    setTeams(t);
    setUsage(u);
    setKeys(k);
    if (!selectedTeamId && t.length > 0) {
      setSelectedTeamId(t[0].id);
    }
  }

  useEffect(() => {
    void loadAll();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function issueKey(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedTeamId) return;
    const res = await apiFetch<VirtualKey & { api_key: string }>("/api/v1/keys", {
      method: "POST",
      body: JSON.stringify({
        name: keyName,
        team_id: selectedTeamId,
        rpm_limit: rpmLimit,
        monthly_budget_usd: budgetUsd,
      }),
    });
    setNewlyIssuedKey(res.api_key);
    setKeyName("");
    await loadAll();
  }

  async function revokeKey(id: string) {
    await apiFetch(`/api/v1/keys/${id}/revoke`, { method: "POST" });
    await loadAll();
  }

  function copyKey() {
    if (!newlyIssuedKey) return;
    void navigator.clipboard.writeText(newlyIssuedKey);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  }

  const teamNameMap = new Map(teams.map((t) => [t.id, t.name]));
  const sampleKey = newlyIssuedKey || "ps_live_YOUR_VIRTUAL_KEY";
  const snippets: Record<"curl" | "python" | "node", string> = {
    curl: `curl -N ${API_BASE}/v1/chat/completions \\
  -H "Authorization: Bearer ${sampleKey}" \\
  -H "Content-Type: application/json" \\
  -d '{
    "model": "mock-shield-1",
    "stream": true,
    "messages": [{"role": "user", "content": "Hello from PromptShield!"}]
  }'`,
    python: `from openai import OpenAI

client = OpenAI(
    base_url="${API_BASE}/v1",
    api_key="${sampleKey}",
)

resp = client.chat.completions.create(
    model="mock-shield-1",
    messages=[{"role": "user", "content": "Check key AKIAIOSFODNN7EXAMPLE"}],
)
print(resp.choices[0].message.content)`,
    node: `import OpenAI from "openai";

const client = new OpenAI({
  baseURL: "${API_BASE}/v1",
  apiKey: "${sampleKey}",
});

const resp = await client.chat.completions.create({
  model: "mock-shield-1",
  messages: [{ role: "user", content: "Hello via PromptShield!" }],
});
console.log(resp.choices[0].message.content);`,
  };

  function copySnippet() {
    void navigator.clipboard.writeText(snippets[snippetTab]);
    setSnippetCopied(true);
    setTimeout(() => setSnippetCopied(false), 1800);
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-white">
          Teams, Virtual Keys & Budgets
        </h1>
        <p className="text-sm text-slate-400 mt-0.5">
          Issue revocable <code className="text-cyan-400">ps_live_...</code> keys, enforce RPM
          limits, and track monthly team budgets.
        </p>
      </div>

      {/* Team Budget Progress Bars */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        {usage.map((u) => {
          const pct = Math.min(100, Math.round((u.used_tokens / Math.max(1, u.monthly_token_limit)) * 100));
          return (
            <div key={u.team_id} className="soc-card p-4 space-y-2.5">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-semibold text-white">{u.team_name}</h3>
                <span className="text-[11px] font-mono text-cyan-400">{pct}%</span>
              </div>
              <div className="h-2 rounded-full bg-slate-800 overflow-hidden">
                <div
                  className={`h-full rounded-full ${
                    pct >= 85 ? "bg-rose-500" : pct >= 60 ? "bg-amber-400" : "bg-cyan-400"
                  }`}
                  style={{ width: `${Math.max(2, pct)}%` }}
                />
              </div>
              <div className="flex justify-between text-[11px] text-slate-400 font-mono">
                <span>{(u.used_tokens / 1000).toFixed(1)}k tok</span>
                <span>${u.used_usd.toFixed(3)} / ${u.monthly_budget_usd}</span>
              </div>
            </div>
          );
        })}
      </div>

      {/* Newly Issued Key Banner */}
      {newlyIssuedKey && (
        <div className="rounded-xl bg-amber-500/10 border border-amber-500/35 p-4 flex flex-wrap items-center justify-between gap-3">
          <div>
            <p className="text-xs font-semibold text-amber-300">
              Virtual Key Created — Copy it now! It will never be shown again.
            </p>
            <code className="block mt-1 font-mono text-xs text-white bg-slate-950 px-3 py-1.5 rounded border border-slate-800">
              {newlyIssuedKey}
            </code>
          </div>
          <button
            onClick={copyKey}
            className="px-3 py-1.5 rounded-lg bg-amber-400 text-slate-950 font-semibold text-xs flex items-center gap-1.5"
          >
            {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
            {copied ? "Copied!" : "Copy Key"}
          </button>
        </div>
      )}

      {/* Issue New Virtual Key */}
      <form onSubmit={issueKey} className="soc-card p-5 space-y-4">
        <h2 className="text-sm font-semibold text-white flex items-center gap-2">
          <KeyRound className="h-4 w-4 text-cyan-400" />
          Issue New Virtual API Key
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
          <input
            required
            placeholder="Key label (e.g. Support Bot Prod)"
            value={keyName}
            onChange={(e) => setKeyName(e.target.value)}
            className="rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-white"
          />
          <select
            value={selectedTeamId}
            onChange={(e) => setSelectedTeamId(e.target.value)}
            className="rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-white"
          >
            {teams.map((t) => (
              <option key={t.id} value={t.id}>
                {t.name}
              </option>
            ))}
          </select>
          <input
            type="number"
            min={1}
            value={rpmLimit}
            onChange={(e) => setRpmLimit(Number(e.target.value))}
            placeholder="RPM limit"
            className="rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-white"
          />
          <input
            type="number"
            min={0}
            value={budgetUsd}
            onChange={(e) => setBudgetUsd(Number(e.target.value))}
            placeholder="Monthly Budget ($)"
            className="rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-white"
          />
        </div>
        <button
          type="submit"
          className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs inline-flex items-center gap-1.5"
        >
          <Plus className="h-3.5 w-3.5" />
          Generate ps_live_ Key
        </button>
      </form>

      {/* Virtual Keys Table */}
      <div className="soc-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-900/70 text-slate-400 uppercase text-[11px] tracking-wider border-b border-slate-800">
              <tr>
                <th className="px-5 py-3">Name</th>
                <th className="px-5 py-3">Prefix</th>
                <th className="px-5 py-3">Team</th>
                <th className="px-5 py-3">RPM</th>
                <th className="px-5 py-3">Budget</th>
                <th className="px-5 py-3">Status</th>
                <th className="px-5 py-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {keys.map((k) => (
                <tr key={k.id} className="hover:bg-slate-800/25">
                  <td className="px-5 py-3.5 font-medium text-white">{k.name}</td>
                  <td className="px-5 py-3.5 font-mono text-cyan-400">{k.key_prefix}…</td>
                  <td className="px-5 py-3.5 text-slate-300">{teamNameMap.get(k.team_id) || "—"}</td>
                  <td className="px-5 py-3.5 font-mono text-slate-300">{k.rpm_limit}/m</td>
                  <td className="px-5 py-3.5 font-mono text-slate-300">${k.monthly_budget_usd}</td>
                  <td className="px-5 py-3.5">
                    <span
                      className={`px-2 py-0.5 rounded-full text-[11px] border ${
                        k.is_active
                          ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
                          : "bg-rose-500/15 text-rose-400 border-rose-500/30"
                      }`}
                    >
                      {k.is_active ? "Active" : "Revoked"}
                    </span>
                  </td>
                  <td className="px-5 py-3.5 text-right">
                    {k.is_active && (
                      <button
                        onClick={() => void revokeKey(k.id)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-[11px] text-rose-300 hover:bg-rose-500/15 border border-rose-500/30 transition"
                      >
                        <ShieldOff className="h-3 w-3" />
                        Revoke
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
      {/* Quick Integration Snippet Generator */}
      <div className="soc-card p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            <Code2 className="h-4 w-4 text-cyan-400" />
            Drop-in OpenAI SDK Integration
          </h2>
          <div className="flex items-center gap-1.5">
            {(["curl", "python", "node"] as const).map((tab) => (
              <button
                key={tab}
                onClick={() => setSnippetTab(tab)}
                className={`px-2.5 py-1 rounded-md text-xs font-mono uppercase transition ${
                  snippetTab === tab
                    ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/35"
                    : "text-slate-400 hover:text-white border border-transparent"
                }`}
              >
                {tab}
              </button>
            ))}
            <button
              onClick={copySnippet}
              className="ml-2 px-2.5 py-1 rounded-md bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 inline-flex items-center gap-1"
            >
              {snippetCopied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
              {snippetCopied ? "Copied" : "Copy"}
            </button>
          </div>
        </div>
        <pre className="rounded-lg bg-slate-950 border border-slate-800 p-4 font-mono text-xs text-emerald-300 overflow-x-auto leading-relaxed">
          {snippets[snippetTab]}
        </pre>
      </div>
    </div>
  );
}
