export type OnuState = "offline" | "waiting" | "congested" | "encrypted";

export interface OnuTopologyNode {
  id: string;
  idx: number;
  port: number;
  tier: 1 | 2 | 3;
  x: number;
  y: number;
}

export interface ModelAssumption {
  name: string;
  key: string;
  value: string;
  source: "benchmark" | "standard" | "assumption";
  note: string;
}

export interface SideMetrics {
  mode: "naive" | "qrevive";
  kex_mode: string;
  num_onus: number;
  fast_mode: boolean;
  sampled_real_crypto_onus: number;
  sim_time_s: number;
  pct_encrypted: number;
  encrypted_count: number;
  t50_s: number | null;
  t95_s: number | null;
  t100_s: number | null;
  tier1_t100_s: number | null;
  tier2_t100_s: number | null;
  messages_sent: number;
  frames_sent: number;
  bytes_sent: number;
  dropped_loss: number;
  dropped_congestion: number;
  total_retries: number;
  olt_cpu_avg_pct: number;
  packets_verified_ok: number;
  packets_held_no_key: number;
  packets_decrypt_failed: number;
  security_events_count: number;
  deferred_refreshes_completed: number;
  mps: number;
  bps: number;
  cpu_pct: number;
  deltas?: [number, OnuState][];
  pulses?: PacketPulse[];
}

export interface PacketPulse {
  onu_id: string;
  port_id: number;
  direction: "up" | "down";
  msg_type: string;
  size_bytes: number;
  dropped: boolean;
}

export interface SecurityEvent {
  time: number;
  mode: string;
  event_type: string;
  onu_id: string;
  port_id: number;
  detail: string;
}

export interface TimelineFrame {
  t: number;
  naive: SideMetrics;
  qrevive: SideMetrics;
  security_events: SecurityEvent[];
}

export interface PacketTraceEntry {
  time: number;
  side: "naive" | "qrevive";
  direction: "up" | "down";
  msg_type: string;
  size_bytes: number;
  num_frames: number;
  dropped: boolean;
  hex_preview: string;
}

export interface OracleSessionResult {
  onu_id: string;
  epoch: number;
  method: string;
  status: "DECRYPTED" | "LOCKED";
  reason: string;
  recovered_plaintext: string | null;
  ciphertext_preview_hex: string;
}

export interface AttackerSummary {
  oracle_label: string;
  tap: {
    target_port_id: number | null;
    recording: boolean;
    control_messages: number;
    data_packets: number;
    unique_onus: number;
  };
  results: OracleSessionResult[];
  decrypted_count: number;
  locked_count: number;
}

export interface ReplayManifestItem {
  id: string;
  title: string;
  filename: string;
  scenario: string;
  kex_mode: string;
  num_onus: number;
  seed: number;
  size_kb: number;
  naive_t100_s: number | null;
  qrevive_t100_s: number | null;
  qrevive_tier1_t100_s: number | null;
}

export interface LoadedReplay {
  scenario: string;
  kex_mode: string;
  num_onus: number;
  seed: number;
  fast_mode: boolean;
  sampled_real_crypto_onus: number;
  assumptions: ModelAssumption[];
  topology: OnuTopologyNode[];
  security_events: SecurityEvent[];
  inspector_traces: {
    naive: Record<string, PacketTraceEntry[]>;
    qrevive: Record<string, PacketTraceEntry[]>;
  };
  attacker_summary: AttackerSummary | null;
  timeline: TimelineFrame[];
}

export interface PolicyConfig {
  onus_per_port: number;
  tier1_pct: number;
  tier2_pct: number;
  tier3_pct: number;
  frame_payload_bytes: number;
  port_bytes_per_sec: number;
  port_frames_per_sec: number;
  olt_bytes_per_sec_per_port: number;
  olt_frames_per_sec_per_port: number;
  olt_max_queue_frames_per_port: number;
  tier1_reserved_share: number;
  tier2_reserved_share: number;
  tier3_share: number;
  base_rtt_s: number;
  loss_prob: number;
  olt_cpu_cores: number;
  olt_cpu_factor: number;
  onu_cpu_factor: number;
  naive_timeout_s: number;
  qrevive_base_timeout_s: number;
  qrevive_max_backoff_s: number;
  qrevive_resume_timeout_s: number;
  qrevive_jitter: number;
  rs_lifetime_s: number;
  refresh_window_s: number;
  deferred_refresh_budget_share: number;
  fast_mode_threshold: number;
  fast_mode_sample_size: number;
  activation_frame_lead: number;
}
