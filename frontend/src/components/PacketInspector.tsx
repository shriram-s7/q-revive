import { ArrowDownLeft, ArrowUpRight, Layers, Search } from "lucide-react";
import type { PacketTraceEntry } from "../types";

interface PacketInspectorProps {
  selectedOnuId: string;
  onSelectOnuId: (id: string) => void;
  availableOnuIds: string[];
  naiveTrace: PacketTraceEntry[];
  qreviveTrace: PacketTraceEntry[];
}

export function PacketInspector({
  selectedOnuId,
  onSelectOnuId,
  availableOnuIds,
  naiveTrace,
  qreviveTrace,
}: PacketInspectorProps) {
  const naiveTotalBytes = naiveTrace.reduce((acc, m) => acc + (m.dropped ? 0 : m.size_bytes), 0);
  const qreviveTotalBytes = qreviveTrace.reduce((acc, m) => acc + (m.dropped ? 0 : m.size_bytes), 0);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      {/* Side-by-side Protocol Comparison Banner */}
      <div className="card">
        <div className="card-title">
          <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
            <Layers size={17} color="var(--cyan)" /> Protocol Wire Comparison: FULL_KEX (Hybrid PQC) vs RESUME
          </span>
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <Search size={14} color="var(--text-muted)" />
            <select
              className="select mono"
              value={selectedOnuId}
              onChange={(e) => onSelectOnuId(e.target.value)}
            >
              {availableOnuIds.slice(0, 160).map((id) => (
                <option key={id} value={id}>
                  {id}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="grid-2">
          <div
            style={{
              background: "rgba(244, 63, 94, 0.08)",
              border: "1px solid rgba(244, 63, 94, 0.3)",
              borderRadius: 10,
              padding: 14,
            }}
          >
            <div style={{ fontSize: 12, fontWeight: 700, color: "#fda4af", textTransform: "uppercase" }}>
              FULL_KEX (Hybrid: X25519 + ML-KEM-768)
            </div>
            <div style={{ fontSize: 28, fontWeight: 800, marginTop: 4 }}>2,451 bytes <span style={{ fontSize: 14, fontWeight: 600, color: "var(--text-muted)" }}>(52 control frames)</span></div>
            <div className="mono" style={{ color: "var(--text-muted)", marginTop: 6 }}>
              INIT 1,244 B (26 fr) + RESP 1,172 B (25 fr) + FIN 35 B (1 fr)
            </div>
          </div>

          <div
            style={{
              background: "rgba(16, 185, 129, 0.08)",
              border: "1px solid rgba(16, 185, 129, 0.3)",
              borderRadius: 10,
              padding: 14,
            }}
          >
            <div style={{ fontSize: 12, fontWeight: 700, color: "#34d399", textTransform: "uppercase" }}>
              RESUME (Ratcheted RS + HMAC-SHA256)
            </div>
            <div style={{ fontSize: 28, fontWeight: 800, marginTop: 4 }}>141 bytes <span style={{ fontSize: 14, fontWeight: 600, color: "var(--text-muted)" }}>(4 control frames · 17.4× smaller)</span></div>
            <div className="mono" style={{ color: "var(--text-muted)", marginTop: 6 }}>
              REQ 31 B (1 fr) + RESP 63 B (2 fr) + ACK 47 B (1 fr)
            </div>
          </div>
        </div>
      </div>

      {/* Per-ONU Message Timelines */}
      <div className="grid-2">
        {[
          { label: `Naive Trace — ${selectedOnuId}`, total: naiveTotalBytes, rows: naiveTrace, accent: "#fda4af" },
          { label: `Q-Revive Trace — ${selectedOnuId}`, total: qreviveTotalBytes, rows: qreviveTrace, accent: "#34d399" },
        ].map((pane) => (
          <div key={pane.label} className="card">
            <div className="card-title">
              <span style={{ color: pane.accent }}>{pane.label}</span>
              <span className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>
                Delivered: {pane.total.toLocaleString()} B ({pane.rows.length} msgs)
              </span>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Dir</th>
                    <th>Message</th>
                    <th>Bytes</th>
                    <th>Hex Preview</th>
                  </tr>
                </thead>
                <tbody>
                  {pane.rows.length === 0 ? (
                    <tr>
                      <td colSpan={5} style={{ textAlign: "center", color: "var(--text-dim)", padding: 24 }}>
                        No trace captured for {selectedOnuId} (traces captured for first 160 ONUs + all Tier-1 ONUs).
                      </td>
                    </tr>
                  ) : (
                    pane.rows.map((m, idx) => (
                      <tr key={`${m.time}-${m.msg_type}-${idx}`} style={{ opacity: m.dropped ? 0.55 : 1 }}>
                        <td className="mono">{m.time.toFixed(3)}s</td>
                        <td>
                          {m.direction === "up" ? (
                            <span title="ONU -> OLT" style={{ color: "#fbbf24" }}>
                              <ArrowUpRight size={14} style={{ verticalAlign: "middle" }} /> UP
                            </span>
                          ) : (
                            <span title="OLT -> ONU" style={{ color: "#22d3ee" }}>
                              <ArrowDownLeft size={14} style={{ verticalAlign: "middle" }} /> DN
                            </span>
                          )}
                        </td>
                        <td>
                          <span className={`pill ${m.dropped ? "pill-red" : m.msg_type.startsWith("FULL") ? "pill-amber" : "pill-green"}`}>
                            {m.msg_type}
                            {m.dropped ? " (DROPPED)" : ""}
                          </span>
                        </td>
                        <td className="mono">
                          {m.size_bytes} B ({m.num_frames}f)
                        </td>
                        <td className="mono" style={{ color: "var(--text-muted)" }}>
                          {m.hex_preview.slice(0, 24)}…
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
