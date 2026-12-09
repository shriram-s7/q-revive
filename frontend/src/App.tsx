import { useCallback, useEffect, useRef, useState } from "react";
import gsap from "gsap";
import {
  Activity,
  BookOpen,
  Cpu,
  FileSearch,
  Play,
  Radio,
  RotateCcw,
  Shield,
  Sliders,
  ZapOff,
} from "lucide-react";
import { AssumptionsModal } from "./components/AssumptionsModal";
import { AttackerConsole } from "./components/AttackerConsole";
import { BlackoutCity } from "./components/BlackoutCity";
import { OperatorConsole } from "./components/OperatorConsole";
import { PacketInspector } from "./components/PacketInspector";
import type {
  AttackerSummary,
  LoadedReplay,
  ModelAssumption,
  OnuState,
  OnuTopologyNode,
  PacketTraceEntry,
  PolicyConfig,
  ReplayManifestItem,
  SecurityEvent,
  SideMetrics,
  TimelineFrame,
} from "./types";
import { fetchAndDecodeReplay, fetchReplayManifest } from "./utils/replayLoader";

type TabId = "city" | "console" | "inspector" | "attacker";

const DEFAULT_POLICY: PolicyConfig = {
  onus_per_port: 64,
  tier1_pct: 0.01,
  tier2_pct: 0.09,
  tier3_pct: 0.9,
  frame_payload_bytes: 48,
  port_bytes_per_sec: 12000,
  port_frames_per_sec: 250,
  olt_bytes_per_sec_per_port: 10000,
  olt_frames_per_sec_per_port: 200,
  olt_max_queue_frames_per_port: 128,
  tier1_reserved_share: 0.35,
  tier2_reserved_share: 0.25,
  tier3_share: 0.4,
  base_rtt_s: 0.002,
  loss_prob: 0.01,
  olt_cpu_cores: 4,
  olt_cpu_factor: 1.0,
  onu_cpu_factor: 5.0,
  naive_timeout_s: 2.0,
  qrevive_base_timeout_s: 1.5,
  qrevive_max_backoff_s: 8.0,
  qrevive_resume_timeout_s: 1.5,
  qrevive_jitter: 0.4,
  rs_lifetime_s: 86400,
  refresh_window_s: 7200,
  deferred_refresh_budget_share: 0.25,
  fast_mode_threshold: 10000,
  fast_mode_sample_size: 500,
  activation_frame_lead: 4,
};

const SCENARIOS = [
  { id: "full_blackout", label: "Full Blackout (0-3 s spread)" },
  { id: "partial_blackout", label: "Partial Blackout (Port 0)" },
  { id: "flapping_power", label: "Flapping Power (10 s)" },
  { id: "olt_reboot", label: "OLT Reboot (SQLite RS)" },
  { id: "mass_first_join", label: "Mass First-Join (No RS)" },
  { id: "attack_replay", label: "Attack: Replay RESUME_RESP" },
  { id: "attacker_run", label: "Attacker: Harvest + Oracle" },
];

export function App() {
  const [activeTab, setActiveTab] = useState<TabId>("city");
  const [backendAvailable, setBackendAvailable] = useState(false);
  const [runMode, setRunMode] = useState<"live" | "replay">("replay");

  // Simulation parameters
  const [scenario, setScenario] = useState("full_blackout");
  const [kexMode, setKexMode] = useState<"classical" | "hybrid">("hybrid");
  const [onuCount, setOnuCount] = useState(1024);
  const [speed, setSpeed] = useState(4);
  const [policy, setPolicy] = useState<PolicyConfig>(DEFAULT_POLICY);

  // Replay catalog & active replay
  const [manifest, setManifest] = useState<ReplayManifestItem[]>([]);
  const [selectedReplayId, setSelectedReplayId] = useState("full_blackout_hybrid");
  const [loadedReplay, setLoadedReplay] = useState<LoadedReplay | null>(null);
  const [replayIdx, setReplayIdx] = useState(0);
  const [replayPlaying, setReplayPlaying] = useState(true);

  // Live / shared visualization state
  const [topology, setTopology] = useState<OnuTopologyNode[]>([]);
  const [assumptions, setAssumptions] = useState<ModelAssumption[]>([]);
  const [timeline, setTimeline] = useState<TimelineFrame[]>([]);
  const [naiveMetrics, setNaiveMetrics] = useState<SideMetrics | null>(null);
  const [qreviveMetrics, setQreviveMetrics] = useState<SideMetrics | null>(null);
  const [securityEvents, setSecurityEvents] = useState<SecurityEvent[]>([]);
  const [attackerSummary, setAttackerSummary] = useState<AttackerSummary | null>(null);

  // Packet inspector state
  const [selectedOnuId, setSelectedOnuId] = useState("onu-00000");
  const [liveTraces, setLiveTraces] = useState<{
    naive: PacketTraceEntry[];
    qrevive: PacketTraceEntry[];
  }>({ naive: [], qrevive: [] });

  const [showAssumptions, setShowAssumptions] = useState(false);
  const [liveRunning, setLiveRunning] = useState(false);

  const naiveStatesRef = useRef<OnuState[]>([]);
  const qreviveStatesRef = useRef<OnuState[]>([]);
  const wsRef = useRef<WebSocket | null>(null);
  const mainRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (mainRef.current) {
      gsap.fromTo(
        mainRef.current,
        { opacity: 0.75, y: 6 },
        { opacity: 1, y: 0, duration: 0.25, ease: "power2.out" }
      );
    }
  }, [activeTab]);

  const applyFrame = useCallback((frame: TimelineFrame) => {
    if (frame.naive.deltas) {
      for (const [idx, st] of frame.naive.deltas) {
        naiveStatesRef.current[idx] = st;
      }
    }
    if (frame.qrevive.deltas) {
      for (const [idx, st] of frame.qrevive.deltas) {
        qreviveStatesRef.current[idx] = st;
      }
    }
    setNaiveMetrics(frame.naive);
    setQreviveMetrics(frame.qrevive);
    if (frame.security_events && frame.security_events.length > 0) {
      setSecurityEvents((prev) => [...prev, ...frame.security_events]);
    }
  }, []);

  // Load replay manifest + probe backend health on mount
  useEffect(() => {
    void (async () => {
      try {
        const items = await fetchReplayManifest();
        setManifest(items);
      } catch {
        // ignore
      }
      try {
        const h = await fetch("/api/health");
        if (h.ok) {
          setBackendAvailable(true);
          const pRes = await fetch("/api/params");
          if (pRes.ok) {
            const pJson = await pRes.json();
            setPolicy(pJson.policy);
            setAssumptions(pJson.assumptions);
          }
        }
      } catch {
        setBackendAvailable(false);
      }
    })();
  }, []);

  const loadReplay = useCallback(async (replayId: string) => {
    const data = await fetchAndDecodeReplay(replayId);
    setRunMode("replay");
    setSelectedReplayId(replayId);
    setLoadedReplay(data);
    setTopology(data.topology);
    setAssumptions(data.assumptions);
    setAttackerSummary(data.attacker_summary);
    setScenario(data.scenario);
    setKexMode(data.kex_mode === "classical" ? "classical" : "hybrid");
    setOnuCount(data.num_onus);
    setSecurityEvents([]);
    setTimeline([]);
    naiveStatesRef.current = new Array<OnuState>(data.num_onus).fill("offline");
    qreviveStatesRef.current = new Array<OnuState>(data.num_onus).fill("offline");
    setReplayIdx(0);
    setReplayPlaying(true);
    if (data.topology.length > 0) {
      setSelectedOnuId(data.topology[0].id);
    }
  }, []);

  // Automatically load initial replay on startup so UI is immediately live/visual
  useEffect(() => {
    void loadReplay("full_blackout_hybrid");
  }, [loadReplay]);

  // Replay playback loop
  useEffect(() => {
    if (runMode !== "replay" || !loadedReplay || !replayPlaying) return;
    if (replayIdx >= loadedReplay.timeline.length) {
      setReplayPlaying(false);
      return;
    }
    const intervalMs = Math.max(25, Math.round(250 / speed));
    const timer = window.setTimeout(() => {
      const frame = loadedReplay.timeline[replayIdx];
      applyFrame(frame);
      setTimeline((prev) => [...prev, frame]);
      setReplayIdx((idx) => idx + 1);
    }, intervalMs);
    return () => window.clearTimeout(timer);
  }, [runMode, loadedReplay, replayPlaying, replayIdx, speed, applyFrame]);

  // WebSocket setup for Live Mode
  const connectWebSocket = useCallback(() => {
    if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) return;
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${window.location.host}/ws/live`);
    ws.onmessage = (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.type === "meta") {
        setTopology(msg.topology);
        setAssumptions(msg.assumptions);
        naiveStatesRef.current = new Array<OnuState>(msg.num_onus).fill("offline");
        qreviveStatesRef.current = new Array<OnuState>(msg.num_onus).fill("offline");
        setTimeline([]);
        setSecurityEvents([]);
        setAttackerSummary(null);
      } else if (msg.type === "frame") {
        applyFrame(msg as TimelineFrame);
        setTimeline((prev) => [...prev, msg as TimelineFrame]);
      } else if (msg.type === "complete") {
        setLiveRunning(false);
        if (msg.attacker_summary) {
          setAttackerSummary(msg.attacker_summary);
        }
      }
    };
    ws.onclose = () => {
      wsRef.current = null;
    };
    wsRef.current = ws;
  }, [applyFrame]);

  const startLiveSimulation = async (
    overrideScenario?: string,
    overrideKex?: "classical" | "hybrid",
    overrideOnus?: number
  ) => {
    if (!backendAvailable) {
      // Fallback gracefully to matching static replay
      const target =
        (overrideKex ?? kexMode) === "classical"
          ? "full_blackout_classical"
          : "full_blackout_hybrid";
      await loadReplay(target);
      return;
    }
    setRunMode("live");
    setReplayPlaying(false);
    setLiveRunning(true);
    connectWebSocket();
    await new Promise((r) => setTimeout(r, 80));
    await fetch("/api/simulation/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        scenario: overrideScenario ?? scenario,
        kex_mode: overrideKex ?? kexMode,
        num_onus: overrideOnus ?? onuCount,
        seed: 42,
        speed,
        policy,
      }),
    });
  };

  const handleCutPower = async () => {
    if (runMode === "live" && liveRunning) {
      await fetch("/api/simulation/cut_power", { method: "POST" });
    } else if (runMode === "live") {
      await startLiveSimulation();
    } else if (loadedReplay) {
      naiveStatesRef.current = new Array<OnuState>(loadedReplay.num_onus).fill("offline");
      qreviveStatesRef.current = new Array<OnuState>(loadedReplay.num_onus).fill("offline");
      setTimeline([]);
      setSecurityEvents([]);
      setReplayIdx(0);
      setReplayPlaying(true);
    }
  };

  const handleSpeedChange = async (newSpeed: number) => {
    setSpeed(newSpeed);
    if (runMode === "live" && backendAvailable) {
      await fetch("/api/simulation/speed", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ speed: newSpeed }),
      });
    }
  };

  const handleSelectOnu = useCallback(
    (onuId: string) => {
      setSelectedOnuId(onuId);
      setActiveTab("inspector");
      if (runMode === "live" && backendAvailable) {
        void fetch(`/api/inspect/${onuId}`)
          .then((r) => (r.ok ? r.json() : null))
          .then((d) => {
            if (d) {
              setLiveTraces({
                naive: d.naive_trace ?? [],
                qrevive: d.qrevive_trace ?? [],
              });
            }
          });
      }
    },
    [runMode, backendAvailable]
  );

  const handleUpdatePolicy = async (updates: Partial<PolicyConfig>) => {
    const merged = { ...policy, ...updates };
    setPolicy(merged);
    if (backendAvailable) {
      const res = await fetch("/api/policy", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(updates),
      });
      if (res.ok) {
        const d = await res.json();
        setAssumptions(d.assumptions);
      }
    }
  };

  const inspectorTraces =
    runMode === "replay" && loadedReplay
      ? {
          naive: loadedReplay.inspector_traces.naive[selectedOnuId] ?? [],
          qrevive: loadedReplay.inspector_traces.qrevive[selectedOnuId] ?? [],
        }
      : liveTraces;

  const numPorts = Math.max(1, Math.ceil(onuCount / policy.onus_per_port));

  return (
    <div className="app-shell">
      {/* Global Top Bar */}
      <header className="topbar">
        <div className="brand-group">
          <div className="brand-mark">
            <Shield size={20} color="#22d3ee" />
            <span>Q-Revive</span>
            <span className="brand-pill">PON Mass Key Recovery</span>
          </div>
          <div className="emulation-notice">
            Emulation — optical layer simulated; cryptography real.
          </div>
        </div>

        <nav className="nav-tabs">
          <button
            className={`nav-tab ${activeTab === "city" ? "active" : ""}`}
            onClick={() => setActiveTab("city")}
          >
            <Activity size={15} /> Blackout City
          </button>
          <button
            className={`nav-tab ${activeTab === "console" ? "active" : ""}`}
            onClick={() => setActiveTab("console")}
          >
            <Sliders size={15} /> Operator Console
          </button>
          <button
            className={`nav-tab ${activeTab === "inspector" ? "active" : ""}`}
            onClick={() => setActiveTab("inspector")}
          >
            <FileSearch size={15} /> Packet Inspector
          </button>
          <button
            className={`nav-tab ${activeTab === "attacker" ? "active" : ""}`}
            onClick={() => setActiveTab("attacker")}
          >
            <Radio size={15} /> Attacker Console
          </button>
        </nav>

        <div className="topbar-right">
          <span className={`mode-badge ${runMode}`}>
            <Cpu size={13} /> {runMode === "live" ? "Live Mode" : "Replay Mode"}
          </span>
          <button className="btn" onClick={() => setShowAssumptions(true)}>
            <BookOpen size={14} /> Model Assumptions
          </button>
        </div>
      </header>

      {/* Shared Controls Strip */}
      <div className="control-strip">
        <div className="control-group">
          <button className="btn btn-danger" onClick={() => void handleCutPower()}>
            <ZapOff size={15} /> Cut Power
          </button>

          <label className="field-label">
            Scenario
            <select
              className="select"
              value={scenario}
              onChange={(e) => {
                const sc = e.target.value;
                setScenario(sc);
                if (backendAvailable && runMode === "live") {
                  void startLiveSimulation(sc, kexMode, onuCount);
                } else {
                  const match = manifest.find((m) => m.scenario === sc);
                  if (match) void loadReplay(match.id);
                }
              }}
            >
              {SCENARIOS.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.label}
                </option>
              ))}
            </select>
          </label>

          <div className="field-label">
            Cryptography
            <div className="segmented">
              <button
                className={kexMode === "classical" ? "active" : ""}
                onClick={() => {
                  setKexMode("classical");
                  if (backendAvailable && runMode === "live") {
                    void startLiveSimulation(scenario, "classical", onuCount);
                  } else {
                    void loadReplay("full_blackout_classical");
                  }
                }}
              >
                Classical (X25519)
              </button>
              <button
                className={kexMode === "hybrid" ? "active" : ""}
                onClick={() => {
                  setKexMode("hybrid");
                  if (backendAvailable && runMode === "live") {
                    void startLiveSimulation(scenario, "hybrid", onuCount);
                  } else {
                    void loadReplay("full_blackout_hybrid");
                  }
                }}
              >
                Hybrid PQC (ML-KEM-768)
              </button>
            </div>
          </div>

          <label className="field-label">
            ONU Fleet
            <select
              className="select"
              disabled={!(backendAvailable && runMode === "live")}
              title={backendAvailable ? "" : "Fleet size is fixed per recorded replay; run the backend locally for live runs"}
              value={onuCount}
              onChange={(e) => {
                const n = Number(e.target.value);
                setOnuCount(n);
                if (backendAvailable && runMode === "live") {
                  void startLiveSimulation(scenario, kexMode, n);
                }
              }}
            >
              <option value={256}>256 ONUs (Real Crypto)</option>
              <option value={512}>512 ONUs (Real Crypto)</option>
              <option value={1024}>1,024 ONUs (Real Crypto)</option>
              <option value={2560}>2,560 ONUs (Real Crypto)</option>
              <option value={10000}>10,000 ONUs (Real Crypto)</option>
              <option value={50000}>50,000 ONUs (Fast Mode)</option>
            </select>
          </label>
        </div>

        <div className="control-group">
          <div className="field-label">
            Speed
            <div className="segmented">
              {[0.5, 1, 2, 4, 8].map((sp) => (
                <button
                  key={sp}
                  className={speed === sp ? "active" : ""}
                  onClick={() => void handleSpeedChange(sp)}
                >
                  {sp}×
                </button>
              ))}
            </div>
          </div>

          <label className="field-label">
            Recorded Replays (.jsonl.gz)
            <select
              className="select"
              value={selectedReplayId}
              onChange={(e) => void loadReplay(e.target.value)}
            >
              {manifest.map((m) => (
                <option key={m.id} value={m.id}>
                  {m.title} ({m.size_kb} KB)
                </option>
              ))}
            </select>
          </label>

          {backendAvailable && (
            <button
              className="btn btn-primary"
              onClick={() => void startLiveSimulation()}
            >
              <Play size={14} /> Run Live
            </button>
          )}

          {runMode === "replay" && loadedReplay && (
            <button
              className="btn"
              onClick={() => {
                if (replayIdx >= loadedReplay.timeline.length) {
                  void loadReplay(selectedReplayId);
                } else {
                  setReplayPlaying((p) => !p);
                }
              }}
            >
              <RotateCcw size={14} />{" "}
              {replayIdx >= loadedReplay.timeline.length
                ? "Replay"
                : replayPlaying
                  ? "Pause"
                  : "Resume"}
            </button>
          )}
        </div>
      </div>

      {/* Main Content Tab */}
      <main className="main-content" ref={mainRef}>
        {activeTab === "city" && (
          <BlackoutCity
            topology={topology}
            naiveStatesRef={naiveStatesRef}
            qreviveStatesRef={qreviveStatesRef}
            naiveMetrics={naiveMetrics}
            qreviveMetrics={qreviveMetrics}
            onSelectOnu={handleSelectOnu}
          />
        )}

        {activeTab === "console" && (
          <OperatorConsole
            mode={runMode}
            policy={policy}
            onUpdatePolicy={(u) => void handleUpdatePolicy(u)}
            timeline={timeline}
            topology={topology}
            qreviveStates={qreviveStatesRef.current}
            securityEvents={securityEvents}
            kexMode={kexMode}
            onSelectOnu={handleSelectOnu}
          />
        )}

        {activeTab === "inspector" && (
          <PacketInspector
            selectedOnuId={selectedOnuId}
            onSelectOnuId={handleSelectOnu}
            availableOnuIds={topology.map((n) => n.id)}
            naiveTrace={inspectorTraces.naive}
            qreviveTrace={inspectorTraces.qrevive}
          />
        )}

        {activeTab === "attacker" && (
          <AttackerConsole
            mode={runMode}
            numPorts={numPorts}
            attackerSummary={attackerSummary}
            onConfigureTap={async (portId, rec) => {
              await fetch("/api/attacker/tap", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ port_id: portId, recording: rec }),
              });
            }}
            onRunOracle={async () => {
              const res = await fetch("/api/attacker/oracle", { method: "POST" });
              if (res.ok) {
                setAttackerSummary(await res.json());
              }
            }}
            onLoadAttackerReplay={async () => {
              await loadReplay("attacker_run");
            }}
          />
        )}
      </main>

      <AssumptionsModal
        open={showAssumptions}
        onClose={() => setShowAssumptions(false)}
        assumptions={assumptions}
      />
    </div>
  );
}
