import { Activity, Cpu, ShieldCheck, ShieldAlert } from "lucide-react";
import type { OnuState, OnuTopologyNode, SideMetrics } from "../types";
import { CityCanvas } from "./CityCanvas";

interface BlackoutCityProps {
  topology: OnuTopologyNode[];
  naiveStatesRef: React.MutableRefObject<OnuState[]>;
  qreviveStatesRef: React.MutableRefObject<OnuState[]>;
  naiveMetrics: SideMetrics | null;
  qreviveMetrics: SideMetrics | null;
  onSelectOnu: (onuId: string) => void;
}

function fmtTime(val: number | null | undefined): string {
  if (val === null || val === undefined) return "—";
  return `${val.toFixed(2)}s`;
}

function fmtBytes(bytes: number): string {
  if (bytes >= 1_000_000) return `${(bytes / 1_000_000).toFixed(2)} MB`;
  if (bytes >= 1_000) return `${(bytes / 1_000).toFixed(1)} KB`;
  return `${bytes} B`;
}

function SidePane({
  side,
  title,
  subtitle,
  topology,
  statesRef,
  metrics,
  onSelectOnu,
}: {
  side: "naive" | "qrevive";
  title: string;
  subtitle: string;
  topology: OnuTopologyNode[];
  statesRef: React.MutableRefObject<OnuState[]>;
  metrics: SideMetrics | null;
  onSelectOnu: (onuId: string) => void;
}) {
  const m = metrics;
  return (
    <section className={`city-pane ${side}`}>
      <div className="pane-header">
        <div>
          <div className="pane-title">
            {side === "naive" ? (
              <ShieldAlert size={17} color="#f43f5e" />
            ) : (
              <ShieldCheck size={17} color="#10b981" />
            )}
            <span>{title}</span>
            {m && (
              <span className={`pill ${m.fast_mode ? "pill-violet" : "pill-cyan"}`}>
                {m.fast_mode
                  ? `Fast Mode (${m.sampled_real_crypto_onus} real-crypto sampled)`
                  : "Real-Crypto Mode (100% real)"}
              </span>
            )}
          </div>
          <div className="pane-subtitle">{subtitle}</div>
        </div>
        <div style={{ textAlign: "right" }}>
          <div style={{ fontSize: 22, fontWeight: 800, color: side === "naive" ? "#fda4af" : "#34d399" }}>
            {m ? `${m.pct_encrypted.toFixed(1)}%` : "0.0%"}
          </div>
          <div style={{ fontSize: 11, color: "var(--text-muted)" }}>
            {m ? `${m.encrypted_count.toLocaleString()} / ${m.num_onus.toLocaleString()} ONUs` : "Ready"}
          </div>
        </div>
      </div>

      <div style={{ position: "relative" }}>
        <CityCanvas
          side={side}
          topology={topology}
          statesRef={statesRef}
          pulses={m?.pulses ?? []}
          onSelectOnu={onSelectOnu}
        />
        <div className="canvas-legend">
          <span>
            <i className="dot-swatch" style={{ background: "#10b981" }} />
            Encrypted
          </span>
          <span>
            <i className="dot-swatch" style={{ background: "#f59e0b" }} />
            Waiting
          </span>
          <span>
            <i className="dot-swatch" style={{ background: "#f43f5e" }} />
            Congested / Timeout
          </span>
          <span>🏥 🚨 Tier-1 · 🏦 Tier-2 · Click any dot to inspect</span>
        </div>
      </div>

      <div className="kpi-grid">
        <div className="kpi-cell">
          <div className="kpi-label">T50 / T95 / T100</div>
          <div className="kpi-value" style={{ fontSize: 16 }}>
            {fmtTime(m?.t50_s)} / {fmtTime(m?.t95_s)} / {fmtTime(m?.t100_s)}
          </div>
          <div className="kpi-sub">Sim clock: {m ? `${m.sim_time_s.toFixed(1)}s` : "0.0s"}</div>
        </div>

        <div className="kpi-cell">
          <div className="kpi-label">Tier-1 Recovery</div>
          <div className="kpi-value" style={{ color: "#22d3ee" }}>
            {fmtTime(m?.tier1_t100_s)}
          </div>
          <div className="kpi-sub">Tier-2: {fmtTime(m?.tier2_t100_s)}</div>
        </div>

        <div className="kpi-cell">
          <div className="kpi-label">Control Load</div>
          <div className="kpi-value" style={{ fontSize: 17 }}>
            {m ? `${Math.round(m.mps)} msg/s` : "0 msg/s"}
          </div>
          <div className="kpi-sub">
            {m ? `${fmtBytes(m.bps)}/s · Total ${fmtBytes(m.bytes_sent)}` : "0 B"}
          </div>
        </div>

        <div className="kpi-cell">
          <div className="kpi-label">OLT CPU / Retries</div>
          <div className="kpi-value" style={{ fontSize: 17 }}>
            <Cpu size={14} style={{ verticalAlign: "middle", marginRight: 4 }} />
            {m ? `${m.cpu_pct.toFixed(0)}%` : "0%"} · {m ? m.total_retries.toLocaleString() : 0}
          </div>
          <div className="kpi-sub">
            <Activity size={11} style={{ verticalAlign: "middle", marginRight: 3 }} />
            Data OK: {m ? m.packets_verified_ok.toLocaleString() : 0} | Held: {m ? m.packets_held_no_key.toLocaleString() : 0}
          </div>
        </div>
      </div>
    </section>
  );
}

export function BlackoutCity({
  topology,
  naiveStatesRef,
  qreviveStatesRef,
  naiveMetrics,
  qreviveMetrics,
  onSelectOnu,
}: BlackoutCityProps) {
  return (
    <>
    <StoryBanner naive={naiveMetrics} qrevive={qreviveMetrics} />
    <div className="split-city">
      <SidePane
        side="naive"
        title="Naive Recovery (Today)"
        subtitle="Immediate FULL_KEX storm · fixed 2.0 s timeout · FCFS · no jitter"
        topology={topology}
        statesRef={naiveStatesRef}
        metrics={naiveMetrics}
        onSelectOnu={onSelectOnu}
      />
      <SidePane
        side="qrevive"
        title="Q-Revive (Post-Quantum Ready)"
        subtitle="Key resumption + Tier-1/2/3 token buckets + jittered backoff + deferred PQC refresh"
        topology={topology}
        statesRef={qreviveStatesRef}
        metrics={qreviveMetrics}
        onSelectOnu={onSelectOnu}
      />
    </div>
    </>
  );
}

function StoryBanner({ naive, qrevive }: { naive: SideMetrics | null; qrevive: SideMetrics | null }) {
  let tone = "info";
  let text: React.ReactNode = "Press Cut Power to start: the city loses power, then every fibre modem needs a new encryption key at once.";
  if (naive && qrevive) {
    const nDone = naive.t100_s !== null;
    const qDone = qrevive.t100_s !== null;
    if (nDone && qDone) {
      const factor = (naive.t100_s as number) / (qrevive.t100_s as number);
      tone = "done";
      text = (
        <>
          <b>Result:</b> today's recovery took <b className="neg">{fmtTime(naive.t100_s)}</b>, Q-Revive took{" "}
          <b className="pos">{fmtTime(qrevive.t100_s)}</b>
          {factor >= 1.5 ? <> (<b className="pos">{factor.toFixed(0)}× faster</b>)</> : <> (no storm without PQC: both fine)</>}
          {qrevive.tier1_t100_s !== null && <>{" · "}hospitals &amp; emergency back in <b className="pos">{fmtTime(qrevive.tier1_t100_s)}</b></>}
          {" · "}control bytes {fmtBytes(naive.bytes_sent)} vs {fmtBytes(qrevive.bytes_sent)}
        </>
      );
    } else if (qDone && !nDone) {
      tone = "progress";
      text = (
        <>
          <b className="pos">Q-Revive: all {qrevive.num_onus.toLocaleString()} modems encrypted in {fmtTime(qrevive.t100_s)}</b>
          {qrevive.tier1_t100_s !== null ? ` (hospitals in ${fmtTime(qrevive.tier1_t100_s)})` : ""}. Today's method is still jammed:{" "}
          <b className="neg">{naive.pct_encrypted.toFixed(0)}% done</b>, {naive.total_retries.toLocaleString()} retries so far.
        </>
      );
    } else if (naive.encrypted_count + qrevive.encrypted_count === 0) {
      tone = "info";
      text = "⚡ Power is back. Every modem now asks the OLT for a new encryption key...";
    } else {
      tone = "progress";
      text = (
        <>
          Recovering · Q-Revive <b className="pos">{qrevive.pct_encrypted.toFixed(0)}%</b> encrypted vs today{" "}
          <b className="neg">{naive.pct_encrypted.toFixed(0)}%</b> at t = {qrevive.sim_time_s.toFixed(1)} s
        </>
      );
    }
  }
  return <div className={`story-banner ${tone}`}>{text}</div>;
}
