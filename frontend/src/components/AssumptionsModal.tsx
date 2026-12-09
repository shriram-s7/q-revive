import { X } from "lucide-react";
import type { ModelAssumption } from "../types";

interface AssumptionsModalProps {
  open: boolean;
  onClose: () => void;
  assumptions: ModelAssumption[];
}

export function AssumptionsModal({ open, onClose, assumptions }: AssumptionsModalProps) {
  if (!open) return null;

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card" onClick={(e) => e.stopPropagation()}>
        <div className="card-title" style={{ marginBottom: 14 }}>
          <span>Model Assumptions & Measured Parameters</span>
          <button className="btn" onClick={onClose}>
            <X size={15} /> Close
          </button>
        </div>
        <p style={{ fontSize: 13, color: "var(--text-muted)", marginTop: 0 }}>
          Every emulation parameter is explicitly labelled by origin: <strong>benchmark</strong> (median of 1,000 real crypto runs),{" "}
          <strong>standard</strong> (FIPS 203 / RFC 7748 / PON architecture), or <strong>assumption</strong> (configurable model parameter).
        </p>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Parameter</th>
                <th>Value</th>
                <th>Source</th>
                <th>Notes</th>
              </tr>
            </thead>
            <tbody>
              {assumptions.map((item) => (
                <tr key={item.key}>
                  <td style={{ fontWeight: 600 }}>{item.name}</td>
                  <td className="mono">{item.value}</td>
                  <td>
                    <span
                      className={`pill ${
                        item.source === "benchmark"
                          ? "pill-green"
                          : item.source === "standard"
                            ? "pill-cyan"
                            : "pill-amber"
                      }`}
                    >
                      {item.source}
                    </span>
                  </td>
                  <td style={{ color: "var(--text-muted)" }}>{item.note}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
