"use client";

import { useEffect, useState, useCallback } from "react";
import type { ApprovalRequest } from "@/lib/redis";

const RISK_COLORS: Record<string, string> = {
  CRITICAL: "border-red-500 bg-red-950/30",
  MEDIUM: "border-yellow-500 bg-yellow-950/30",
  LOW: "border-green-500 bg-green-950/20",
};

const RISK_BADGE: Record<string, string> = {
  CRITICAL: "bg-red-600 text-white",
  MEDIUM: "bg-yellow-500 text-black",
  LOW: "bg-green-600 text-white",
};

function timeLeft(expiresAt: string): string {
  const diff = Math.max(0, new Date(expiresAt).getTime() - Date.now());
  const secs = Math.floor(diff / 1000);
  if (secs <= 0) return "expired";
  return `${secs}s`;
}

function ApprovalCard({
  req,
  onApprove,
  onCancel,
  loading,
}: {
  req: ApprovalRequest;
  onApprove: (id: string) => void;
  onCancel: (id: string) => void;
  loading: string | null;
}) {
  const [, setTick] = useState(0);
  useEffect(() => {
    const t = setInterval(() => setTick((n) => n + 1), 1000);
    return () => clearInterval(t);
  }, []);

  const isLoading = loading === req.id;
  const color = RISK_COLORS[req.risk] ?? RISK_COLORS.LOW;
  const badge = RISK_BADGE[req.risk] ?? RISK_BADGE.LOW;

  return (
    <div className={`rounded-lg border p-4 space-y-3 ${color}`}>
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <span className={`text-xs font-bold px-2 py-0.5 rounded ${badge}`}>
            {req.risk}
          </span>
          <span className="text-xs text-gray-400">{req.query_type}</span>
          {req.is_ai_agent && (
            <span className="text-xs bg-purple-700 text-white px-2 py-0.5 rounded">
              AI Agent
            </span>
          )}
          <span className="text-xs bg-gray-700 px-2 py-0.5 rounded uppercase">
            {req.environment}
          </span>
        </div>
        <span className="text-xs text-gray-400">
          Expires: <span className="text-white font-bold">{timeLeft(req.expires_at)}</span>
        </span>
      </div>

      <div>
        <pre className="text-sm text-gray-100 bg-gray-900 rounded p-3 overflow-x-auto whitespace-pre-wrap break-all">
          {req.sql}
        </pre>
      </div>

      <div className="grid grid-cols-2 gap-2 text-xs text-gray-400">
        <div>
          <span className="text-gray-500">Tables: </span>
          <span className="text-gray-200">{req.tables?.join(", ") || "—"}</span>
        </div>
        <div>
          <span className="text-gray-500">User: </span>
          <span className="text-gray-200">{req.username}</span>
        </div>
        <div>
          <span className="text-gray-500">Database: </span>
          <span className="text-gray-200">{req.database || "—"}</span>
        </div>
        <div>
          <span className="text-gray-500">From: </span>
          <span className="text-gray-200">{req.client_addr}</span>
        </div>
      </div>

      <div className="text-xs text-yellow-400 italic">{req.reason}</div>

      <div className="flex gap-2 pt-1">
        <button
          onClick={() => onApprove(req.id)}
          disabled={isLoading}
          className="flex-1 bg-green-600 hover:bg-green-500 disabled:opacity-50 text-white font-bold py-2 px-4 rounded transition-colors"
        >
          {isLoading ? "..." : "APPROVE"}
        </button>
        <button
          onClick={() => onCancel(req.id)}
          disabled={isLoading}
          className="flex-1 bg-red-700 hover:bg-red-600 disabled:opacity-50 text-white font-bold py-2 px-4 rounded transition-colors"
        >
          {isLoading ? "..." : "CANCEL"}
        </button>
      </div>
    </div>
  );
}

export default function Dashboard() {
  const [approvals, setApprovals] = useState<ApprovalRequest[]>([]);
  const [loading, setLoading] = useState<string | null>(null);
  const [lastUpdated, setLastUpdated] = useState<Date>(new Date());

  const fetchApprovals = useCallback(async () => {
    const res = await fetch("/api/approvals");
    if (res.ok) {
      const data = await res.json();
      setApprovals(data.approvals ?? []);
      setLastUpdated(new Date());
    }
  }, []);

  useEffect(() => {
    fetchApprovals();
    const interval = setInterval(fetchApprovals, 2000);
    return () => clearInterval(interval);
  }, [fetchApprovals]);

  const handleApprove = async (id: string) => {
    setLoading(id);
    try {
      await fetch("/api/approve", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id, approver_id: "dashboard-dba" }),
      });
      await fetchApprovals();
    } finally {
      setLoading(null);
    }
  };

  const handleCancel = async (id: string) => {
    setLoading(id);
    try {
      await fetch("/api/cancel", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id }),
      });
      await fetchApprovals();
    } finally {
      setLoading(null);
    }
  };

  return (
    <div className="max-w-3xl mx-auto p-6 space-y-6">
      <div className="flex items-center justify-between border-b border-gray-800 pb-4">
        <div>
          <h1 className="text-xl font-bold text-white">SafeBase</h1>
          <p className="text-xs text-gray-500">Database Query Approval Dashboard</p>
        </div>
        <div className="text-right">
          <div className="flex items-center gap-2">
            <div className="w-2 h-2 rounded-full bg-green-400 animate-pulse" />
            <span className="text-xs text-gray-400">Live</span>
          </div>
          <p className="text-xs text-gray-600 mt-1">
            Updated {lastUpdated.toLocaleTimeString()}
          </p>
        </div>
      </div>

      {approvals.length === 0 ? (
        <div className="text-center py-16 text-gray-600">
          <div className="text-4xl mb-3">✓</div>
          <p className="text-sm">No pending approvals</p>
          <p className="text-xs mt-1">All queries are passing through safely</p>
        </div>
      ) : (
        <div className="space-y-4">
          <p className="text-sm text-gray-400">
            {approvals.length} pending approval{approvals.length !== 1 ? "s" : ""}
          </p>
          {approvals.map((req) => (
            <ApprovalCard
              key={req.id}
              req={req}
              onApprove={handleApprove}
              onCancel={handleCancel}
              loading={loading}
            />
          ))}
        </div>
      )}
    </div>
  );
}
