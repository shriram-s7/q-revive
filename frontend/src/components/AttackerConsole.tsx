import { useState } from "react";
import { FastForward, Lock, Radio, ShieldOff } from "lucide-react";
import type { AttackerSummary } from "../types";

interface AttackerConsoleProps {
  mode: "live" | "replay";
  numPorts: number;
  attackerSummary: AttackerSummary | null;
  onConfigureTap: (portId: number, recording: boolean) => Promise<void>;
  onRunOracle: () => Promise<void>;
  onLoadAttackerReplay: () => Promise<void>;
}

export function AttackerConsole({
  mode,
  numPorts,
  attackerSummary,
  onConfigureTap,
  onRunOracle,
  onLoadAttackerReplay,
}: AttackerConsoleProps) {
  const [portId, setPortId] = useState(0);
  const [recording, setRecording] = useState(true);
  const [oracleRevealed, setOracleRevealed] = useState(mode === "replay" && Boolean(attackerSummary));
  const [busy, setBusy] = useState(false);

  const handleRecordToggle = async () => {
    const next = !recording;
    setRecording(next);
    if (mode === "live") {
      await onConfigureTap(portId, next);
    }
  };

  const handleRunOracle = async () => {
    setBusy(true);
    try {
      if (mode === "live") {
        await onRunOracle();
      } else if (!attackerSummary) {
        await onLoadAttackerReplay();
      }
      setOracleRevealed(true);
    } finally {
      setBusy(false);
    }
  };

  const results = oracleRevealed && attackerSummary ? attackerSummary.results : [];
  const decryptedCount = results.filter((r) => r.status === "DECRYPTED").length;
  const lockedCount = results.filter((r) => r.status === "LOCKED").length;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div className="card">
        <div className="card-title">
          <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
            <Radio size={17} color="#f43f5e" /> Passive Fibre Tap — &ldquo;Harvest Now, Decrypt Later&rdquo;
          </span>
          <span className="pill pill-amber">Simulation — future large-scale quantum computer</span>
        </div>

        <p style={{ fontSize: 13, color: "var(--text-muted)", marginTop: 0 }}>
          A passive optical splitter tap captures control-plane handshakes and AES-128-CTR traffic on the selected PON segment.
          When fast-forwarded to a <strong>future large-scale quantum computer</strong> capable of breaking X25519 (but not ML-KEM-768),
          classical exchanges become readable while hybrid and hybrid-rooted resumed sessions remain locked.
        </p>

        <div style={{ display: "flex", flexWrap: "wrap", gap: 12, alignItems: "flex-end" }}>
          <label className="field-label">
            Tapped Fibre Segment
            <select
              className="select"
              value={portId}
              onChange={(e) => {
                const p = Number(e.target.value);
                setPortId(p);
                if (mode === "live") void onConfigureTap(p, recording);
              }}
            >
              {Array.from({ length: Math.min(numPorts, 16) }, (_, i) => (
                <option key={i} value={i}>
                  PON Port {i} (64 ONUs)
                </option>
              ))}
            </select>
          </label>

          <button
            className={`btn ${recording ? "btn-danger" : ""}`}
            onClick={() => void handleRecordToggle()}
          >
            <Radio size={14} /> {recording ? "Recording Tap (Active)" : "Record"}
          </button>

          <button
            className="btn btn-primary"
            disabled={busy}
            onClick={() => void handleRunOracle()}
          >
            <FastForward size={15} /> Fast-forward: future quantum computer
          </button>

          {mode === "replay" && !attackerSummary && (
            <button className="btn" onClick={() => void onLoadAttackerReplay()}>
              Load Recorded Attacker Run
            </button>
          )}
        </div>

        {attackerSummary && (
          <div className="grid-3" style={{ marginTop: 14 }}>
            <div className="kpi-cell">
              <div className="kpi-label">Harvested Traffic (Port {attackerSummary.tap.target_port_id ?? 0})</div>
              <div className="kpi-value">{attackerSummary.tap.data_packets.toLocaleString()} pkts</div>
              <div className="kpi-sub">{attackerSummary.tap.control_messages.toLocaleString()} control msgs captured</div>
            </div>
            <div className="kpi-cell">
              <div className="kpi-label">Decrypted by Quantum Oracle</div>
              <div className="kpi-value" style={{ color: "#fda4af" }}>
                {oracleRevealed ? decryptedCount : "—"}
              </div>
              <div className="kpi-sub">Classical X25519 sessions broken</div>
            </div>
            <div className="kpi-cell">
              <div className="kpi-label">Quantum-Safe (Locked)</div>
              <div className="kpi-value" style={{ color: "#34d399" }}>
                {oracleRevealed ? lockedCount : "—"}
              </div>
              <div className="kpi-sub">Hybrid ML-KEM-768 + RESUME protected</div>
            </div>
          </div>
        )}
      </div>

      <div className="card">
        <div className="card-title">
          <span>Quantum Oracle Session Analysis</span>
          <span className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>
            future large-scale quantum computer
          </span>
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>ONU ID</th>
                <th>Epoch</th>
                <th>Key Method</th>
                <th>Status</th>
                <th>Captured Ciphertext / Recovered Plaintext</th>
              </tr>
            </thead>
            <tbody>
              {results.length === 0 ? (
                <tr>
                  <td colSpan={5} style={{ textAlign: "center", color: "var(--text-dim)", padding: 26 }}>
                    Press &ldquo;Fast-forward: future quantum computer&rdquo; (or load the Attacker Run replay) to inspect decryption results.
                  </td>
                </tr>
              ) : (
                results.map((r, i) => (
                  <tr key={`${r.onu_id}-${r.epoch}-${r.method}-${i}`}>
                    <td className="mono">{r.onu_id}</td>
                    <td className="mono">{r.epoch}</td>
                    <td>
                      <span
                        className={`pill ${
                          r.method === "full_kex_classical"
                            ? "pill-red"
                            : r.method === "full_kex_hybrid"
                              ? "pill-cyan"
                              : "pill-green"
                        }`}
                      >
                        {r.method}
                      </span>
                    </td>
                    <td>
                      {r.status === "DECRYPTED" ? (
                        <span className="pill pill-red" style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                          <ShieldOff size={11} /> DECRYPTED
                        </span>
                      ) : (
                        <span className="pill pill-green" style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                          <Lock size={11} /> LOCKED
                        </span>
                      )}
                    </td>
                    <td className="mono">
                      {r.status === "DECRYPTED" ? (
                        <span style={{ color: "#fda4af" }}>{r.recovered_plaintext}</span>
                      ) : (
                        <span style={{ color: "var(--text-muted)" }}>
                          0x{r.ciphertext_preview_hex}… — {r.reason}
                        </span>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
