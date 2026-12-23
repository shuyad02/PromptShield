"use client";

import React, { useEffect, useState } from "react";
import { Plus, Trash2 } from "lucide-react";
import { actionBadgeClasses, apiFetch } from "@/lib/api";
import type { Policy, PolicyAction } from "@/lib/types";

export default function PoliciesPage() {
  const [policies, setPolicies] = useState<Policy[]>([]);
  const [name, setName] = useState("");
  const [priority, setPriority] = useState(50);
  const [action, setAction] = useState<PolicyAction>("BLOCK");
  const [minRisk, setMinRisk] = useState(60);
  const [category, setCategory] = useState("injection");
  const [error, setError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);

  async function loadPolicies() {
    const data = await apiFetch<Policy[]>("/api/v1/policies");
    setPolicies(data);
  }

  useEffect(() => {
    void loadPolicies();
  }, []);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setCreating(true);
    try {
      await apiFetch("/api/v1/policies", {
        method: "POST",
        body: JSON.stringify({
          name,
          priority,
          action,
          conditions: {
            min_risk_score: minRisk,
            categories: category ? [category] : undefined,
          },
        }),
      });
      setName("");
      await loadPolicies();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create policy");
    } finally {
      setCreating(false);
    }
  }

  async function togglePolicy(p: Policy) {
    await apiFetch(`/api/v1/policies/${p.id}`, {
      method: "PATCH",
      body: JSON.stringify({ enabled: !p.enabled }),
    });
    await loadPolicies();
  }

  async function deletePolicy(id: string) {
    await apiFetch(`/api/v1/policies/${id}`, { method: "DELETE" });
    await loadPolicies();
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-white">Policy Engine</h1>
        <p className="text-sm text-slate-400 mt-0.5">
          Configure prioritized ALLOW, WARN_AND_LOG, REDACT, and BLOCK rules across your org.
        </p>
      </div>

      {/* Create Policy Form */}
      <form onSubmit={handleCreate} className="soc-card p-5 space-y-4">
        <h2 className="text-sm font-semibold text-white">Create Guardrail Rule</h2>
        <div className="grid grid-cols-1 md:grid-cols-5 gap-3">
          <input
            required
            placeholder="Rule name (e.g. Block Secrets in Prod)"
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="md:col-span-2 rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-white"
          />
          <select
            value={action}
            onChange={(e) => setAction(e.target.value as PolicyAction)}
            className="rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-white"
          >
            <option value="BLOCK">BLOCK</option>
            <option value="REDACT">REDACT</option>
            <option value="WARN_AND_LOG">WARN_AND_LOG</option>
            <option value="ALLOW">ALLOW</option>
          </select>
          <select
            value={category}
            onChange={(e) => setCategory(e.target.value)}
            className="rounded-lg bg-slate-950 border border-slate-700 px-3 py-2 text-xs text-white"
          >
            <option value="injection">Injection</option>
            <option value="secret">Secret</option>
            <option value="pii">PII</option>
            <option value="">Any Category</option>
          </select>
          <div className="flex gap-2">
            <input
              type="number"
              min={0}
              max={100}
              value={minRisk}
              onChange={(e) => setMinRisk(Number(e.target.value))}
              title="Minimum Risk Score"
              className="w-20 rounded-lg bg-slate-950 border border-slate-700 px-2.5 py-2 text-xs text-white"
            />
            <input
              type="number"
              min={1}
              max={9999}
              value={priority}
              onChange={(e) => setPriority(Number(e.target.value))}
              title="Priority (lower runs first)"
              className="w-20 rounded-lg bg-slate-950 border border-slate-700 px-2.5 py-2 text-xs text-white"
            />
          </div>
        </div>
        {error && <p className="text-xs text-rose-400">{error}</p>}
        <button
          type="submit"
          disabled={creating}
          className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs inline-flex items-center gap-1.5 transition"
        >
          <Plus className="h-3.5 w-3.5" />
          {creating ? "Saving..." : "Add Policy Rule"}
        </button>
      </form>

      {/* Policy List */}
      <div className="soc-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-900/70 text-slate-400 uppercase text-[11px] tracking-wider border-b border-slate-800">
              <tr>
                <th className="px-5 py-3">Priority</th>
                <th className="px-5 py-3">Policy Name</th>
                <th className="px-5 py-3">Action</th>
                <th className="px-5 py-3">Conditions</th>
                <th className="px-5 py-3">Status</th>
                <th className="px-5 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {policies.map((p) => (
                <tr key={p.id} className="hover:bg-slate-800/25">
                  <td className="px-5 py-3.5 font-mono text-slate-300">{p.priority}</td>
                  <td className="px-5 py-3.5">
                    <div className="font-medium text-white">{p.name}</div>
                    {p.description && (
                      <div className="text-[11px] text-slate-500 mt-0.5">{p.description}</div>
                    )}
                  </td>
                  <td className="px-5 py-3.5">
                    <span
                      className={`px-2 py-0.5 rounded-md font-mono font-semibold text-[11px] ${actionBadgeClasses(
                        p.action
                      )}`}
                    >
                      {p.action}
                    </span>
                  </td>
                  <td className="px-5 py-3.5 font-mono text-[11px] text-slate-400">
                    {JSON.stringify(p.conditions)}
                  </td>
                  <td className="px-5 py-3.5">
                    <button
                      onClick={() => void togglePolicy(p)}
                      className={`px-2.5 py-1 rounded-full text-[11px] font-medium border transition ${
                        p.enabled
                          ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
                          : "bg-slate-800 text-slate-400 border-slate-700"
                      }`}
                    >
                      {p.enabled ? "Enabled" : "Disabled"}
                    </button>
                  </td>
                  <td className="px-5 py-3.5 text-right">
                    <button
                      onClick={() => void deletePolicy(p.id)}
                      className="p-1.5 rounded-md text-slate-500 hover:text-rose-400 hover:bg-slate-800 transition"
                      title="Delete policy"
                    >
                      <Trash2 className="h-4 w-4" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
