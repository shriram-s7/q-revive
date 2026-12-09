import { useMemo, useState } from "react";
import { AlertTriangle, Save, Search, Sliders } from "lucide-react";
import type {
  OnuState,
  OnuTopologyNode,
  PolicyConfig,
  SecurityEvent,
  TimelineFrame,
} from "../types";

interface OperatorConsoleProps {
  mode: "live" | "replay";
  policy: PolicyConfig;
  onUpdatePolicy: (updates: Partial<PolicyConfig>) => void;
  timeline: TimelineFrame[];
  topology: OnuTopologyNode[];
  qreviveStates: OnuState[];
  securityEvents: SecurityEvent[];
  kexMode: string;
  onSelectOnu: (onuId: string) => void;
}

function DualLineChart({
  title,
  unit,
  frames,
  getNaive,
  getQrevive,
  maxYOverride,
}: {
  title: string;
  unit: string;
  frames: TimelineFrame[];
  getNaive: (f: TimelineFrame) => number;
  getQrevive: (f: TimelineFrame) => number;
  maxYOverride?: number;
}) {
  const w = 420;
  const h = 155;
  const padL = 42;
  const padR = 12;
  const padT = 14;
  const padB = 24;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;

  const { naivePath, qrevivePath, maxT, maxY } = useMemo(() => {
    if (frames.length === 0) {
      return { naivePath: "", qrevivePath: "", maxT: 10, maxY: maxYOverride ?? 100 };
    }
    const mt = Math.max(1, frames[frames.length - 1].t);
    let my = maxYOverride ?? 1;
    if (maxYOverride === undefined) {
      for (const f of frames) {
        my = Math.max(my, getNaive(f), getQrevive(f));
      }
      my *= 1.1;
    }
    const build = (fn: (f: TimelineFrame) => number) =>
      frames
        .map((f, idx) => {
          const x = padL + (f.t / mt) * plotW;
          const y = padT + plotH - (Math.min(my, fn(f)) / my) * plotH;
          return `${idx === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`;
        })
        .join(" ");
    return {
      naivePath: build(getNaive),
      qrevivePath: build(getQrevive),
      maxT: mt,
      maxY: my,
    };
  }, [frames, getNaive, getQrevive, maxYOverride, plotH, plotW]);

  return (
    <div className="card" style={{ padding: 14 }}>
      <div className="card-title" style={{ fontSize: 13, marginBottom: 8 }}>
        <span>{title}</span>
        <span style={{ fontSize: 11, color: "var(--text-muted)" }}>
          <span style={{ color: "#f43f5e", marginRight: 10 }}>● Naive</span>
          <span style={{ color: "#10b981" }}>● Q-Revive</span>
        </span>
      </div>
      <svg viewBox={`0 0 ${w} ${h}`} style={{ width: "100%", height: 155, display: "block" }}>
        {[0, 0.5, 1].map((frac) => {
          const y = padT + plotH * (1 - frac);
          const val = maxY * frac;
          return (
            <g key={frac}>
              <line x1={padL} y1={y} x2={w - padR} y2={y} stroke="#1e293b" strokeWidth="1" />
              <text x={padL - 5} y={y + 3} textAnchor="end" fontSize="9" fill="#64748b">
                {val >= 1000 ? `${(val / 1000).toFixed(0)}k` : val.toFixed(0)}
                {unit}
              </text>
            </g>
          );
        })}
        <text x={padL} y={h - 6} fontSize="9" fill="#64748b">
          0s
        </text>
        <text x={w - padR} y={h - 6} textAnchor="end" fontSize="9" fill="#64748b">
          {maxT.toFixed(1)}s
        </text>
        {naivePath && <path d={naivePath} fill="none" stroke="#f43f5e" strokeWidth="2" />}
        {qrevivePath && <path d={qrevivePath} fill="none" stroke="#10b981" strokeWidth="2.2" />}
      </svg>
    </div>
  );
}

export function OperatorConsole({
  mode,
  policy,
  onUpdatePolicy,
  timeline,
  topology,
  qreviveStates,
  securityEvents,
  kexMode,
  onSelectOnu,
}: OperatorConsoleProps) {
  const [draft, setDraft] = useState<PolicyConfig>(policy);
  const [search, setSearch] = useState("");
  const [tierFilter, setTierFilter] = useState<string>("all");
  const [savedNotice, setSavedNotice] = useState(false);

  const filteredOnus = useMemo(() => {
    const q = search.trim().toLowerCase();
    const out: OnuTopologyNode[] = [];
    for (const node of topology) {
      if (q && !node.id.toLowerCase().includes(q)) continue;
      if (tierFilter !== "all" && String(node.tier) !== tierFilter) continue;
      out.push(node);
      if (out.length >= 120) break;
    }
    return out;
  }, [topology, search, tierFilter]);

  const handleSave = () => {
    onUpdatePolicy(draft);
    setSavedNotice(true);
    setTimeout(() => setSavedNotice(false), 1800);
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      {/* Live Charts */}
      <div className="grid-3">
        <DualLineChart
          title="% ONUs Encrypted vs Time"
          unit="%"
          frames={timeline}
          getNaive={(f) => f.naive.pct_encrypted}
          getQrevive={(f) => f.qrevive.pct_encrypted}
          maxYOverride={100}
        />
        <DualLineChart
          title="Control-Plane Load (bytes/s)"
          unit=""
          frames={timeline}
          getNaive={(f) => f.naive.bps}
          getQrevive={(f) => f.qrevive.bps}
        />
        <DualLineChart
          title="OLT Crypto CPU (%): near 0, the bottleneck is the control channel"
          unit="%"
          frames={timeline}
          getNaive={(f) => f.naive.cpu_pct}
          getQrevive={(f) => f.qrevive.cpu_pct}
          maxYOverride={100}
        />
      </div>

      <div className="grid-2">
        {/* Policy Editor */}
        <div className="card">
          <div className="card-title">
            <span style={{ display: "inline-flex", alignItems: "center", gap: 7 }}>
              <Sliders size={16} color="var(--cyan)" /> Controller Policy Editor
            </span>
            {mode === "replay" && (
              <span className="pill pill-violet">Applies on next Live run</span>
            )}
          </div>

          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(3, minmax(0, 1fr))",
              gap: 10,
            }}
          >
            <label className="field-label">
              Tier-1 Share (%)
              <input
                className="input"
                type="number"
                step="1"
                value={Math.round(draft.tier1_pct * 100)}
                onChange={(e) =>
                  setDraft({ ...draft, tier1_pct: Math.max(0.01, Number(e.target.value) / 100) })
                }
              />
            </label>
            <label className="field-label">
              Tier-2 Share (%)
              <input
                className="input"
                type="number"
                step="1"
                value={Math.round(draft.tier2_pct * 100)}
                onChange={(e) =>
                  setDraft({ ...draft, tier2_pct: Math.max(0.01, Number(e.target.value) / 100) })
                }
              />
            </label>
            <label className="field-label">
              Loss Probability (%)
              <input
                className="input"
                type="number"
                step="0.5"
                value={Number((draft.loss_prob * 100).toFixed(1))}
                onChange={(e) =>
                  setDraft({ ...draft, loss_prob: Math.min(0.25, Math.max(0, Number(e.target.value) / 100)) })
                }
              />
            </label>

            <label className="field-label">
              Port Rate (B/s)
              <input
                className="input"
                type="number"
                step="1000"
                value={draft.port_bytes_per_sec}
                onChange={(e) =>
                  setDraft({ ...draft, port_bytes_per_sec: Number(e.target.value) })
                }
              />
            </label>
            <label className="field-label">
              OLT Rate / Port (B/s)
              <input
                className="input"
                type="number"
                step="1000"
                value={draft.olt_bytes_per_sec_per_port}
                onChange={(e) =>
                  setDraft({ ...draft, olt_bytes_per_sec_per_port: Number(e.target.value) })
                }
              />
            </label>
            <label className="field-label">
              RS Lifetime (hours)
              <input
                className="input"
                type="number"
                step="1"
                value={Math.round(draft.rs_lifetime_s / 3600)}
                onChange={(e) =>
                  setDraft({ ...draft, rs_lifetime_s: Number(e.target.value) * 3600 })
                }
              />
            </label>

            <label className="field-label">
              Refresh Window (hours)
              <input
                className="input"
                type="number"
                step="0.5"
                value={Number((draft.refresh_window_s / 3600).toFixed(1))}
                onChange={(e) =>
                  setDraft({ ...draft, refresh_window_s: Number(e.target.value) * 3600 })
                }
              />
            </label>
            <label className="field-label">
              Q-Revive Timeout (s)
              <input
                className="input"
                type="number"
                step="0.25"
                value={draft.qrevive_base_timeout_s}
                onChange={(e) =>
                  setDraft({ ...draft, qrevive_base_timeout_s: Number(e.target.value) })
                }
              />
            </label>
            <label className="field-label">
              Max Backoff (s)
              <input
                className="input"
                type="number"
                step="1"
                value={draft.qrevive_max_backoff_s}
                onChange={(e) =>
                  setDraft({ ...draft, qrevive_max_backoff_s: Number(e.target.value) })
                }
              />
            </label>
          </div>

          <div style={{ marginTop: 12, display: "flex", alignItems: "center", gap: 10 }}>
            <button className="btn btn-primary" onClick={handleSave}>
              <Save size={14} /> Apply Policy
            </button>
            {savedNotice && (
              <span style={{ fontSize: 12, color: "var(--emerald)", fontWeight: 600 }}>
                Policy updated
              </span>
            )}
          </div>
        </div>

        {/* Security Events Feed */}
        <div className="card">
          <div className="card-title">
            <span style={{ display: "inline-flex", alignItems: "center", gap: 7 }}>
              <AlertTriangle size={16} color="var(--amber)" /> Security Events Feed
            </span>
            <span className="pill pill-amber">{securityEvents.length} events</span>
          </div>
          <div className="table-wrap" style={{ maxHeight: 245 }}>
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Event</th>
                  <th>ONU</th>
                  <th>Detail</th>
                </tr>
              </thead>
              <tbody>
                {securityEvents.length === 0 ? (
                  <tr>
                    <td colSpan={4} style={{ color: "var(--text-dim)", textAlign: "center", padding: 24 }}>
                      No security anomalies recorded in this run. Try &ldquo;Attack: Replay&rdquo; or increase channel loss.
                    </td>
                  </tr>
                ) : (
                  securityEvents.slice(-80).reverse().map((ev, i) => (
                    <tr key={`${ev.time}-${ev.onu_id}-${i}`}>
                      <td className="mono">{ev.time.toFixed(2)}s</td>
                      <td>
                        <span
                          className={`pill ${
                            ev.event_type.includes("replay") || ev.event_type.includes("mac") || ev.event_type.includes("rollback")
                              ? "pill-red"
                              : "pill-amber"
                          }`}
                        >
                          {ev.event_type}
                        </span>
                      </td>
                      <td className="mono">{ev.onu_id}</td>
                      <td style={{ color: "var(--text-muted)", fontSize: 12 }}>{ev.detail}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Searchable ONU Table */}
      <div className="card">
        <div className="card-title">
          <span>ONU Fleet Table (Q-Revive Controller View — showing {filteredOnus.length} of {topology.length.toLocaleString()})</span>
          <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
            <div style={{ position: "relative" }}>
              <Search
                size={14}
                style={{ position: "absolute", left: 9, top: 9, color: "var(--text-dim)" }}
              />
              <input
                className="input"
                style={{ paddingLeft: 28, width: 190 }}
                placeholder="Search onu-000..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </div>
            <select
              className="select"
              value={tierFilter}
              onChange={(e) => setTierFilter(e.target.value)}
            >
              <option value="all">All Tiers</option>
              <option value="1">Tier 1 (Critical)</option>
              <option value="2">Tier 2 (Business)</option>
              <option value="3">Tier 3 (Residential)</option>
            </select>
          </div>
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>ONU ID</th>
                <th>Port</th>
                <th>Tier</th>
                <th>State</th>
                <th>Epoch</th>
                <th>RS Expiry</th>
                <th>Key Method</th>
                <th>Inspect</th>
              </tr>
            </thead>
            <tbody>
              {filteredOnus.map((n) => {
                const st = qreviveStates[n.idx] || "offline";
                const pillCls =
                  st === "encrypted"
                    ? "pill-green"
                    : st === "waiting"
                      ? "pill-amber"
                      : st === "congested"
                        ? "pill-red"
                        : "pill-cyan";
                return (
                  <tr key={n.id}>
                    <td className="mono">{n.id}</td>
                    <td className="mono">PON-{n.port}</td>
                    <td>
                      {n.tier === 1 ? "Tier 1 🏥" : n.tier === 2 ? "Tier 2 🏦" : "Tier 3"}
                    </td>
                    <td>
                      <span className={`pill ${pillCls}`}>{st}</span>
                    </td>
                    <td className="mono">{st === "encrypted" ? 1 : 0}</td>
                    <td className="mono">{Math.round(policy.rs_lifetime_s / 3600)}h</td>
                    <td className="mono">
                      {st === "encrypted"
                        ? kexMode === "classical"
                          ? "RESUME / FULL_CLS"
                          : "RESUME (Hybrid-rooted)"
                        : "pending"}
                    </td>
                    <td>
                      <button className="btn" style={{ padding: "4px 9px", fontSize: 12 }} onClick={() => onSelectOnu(n.id)}>
                        Inspect
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
