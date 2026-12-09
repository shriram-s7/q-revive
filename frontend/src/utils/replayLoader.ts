import pako from "pako";
import type { LoadedReplay, ReplayManifestItem, TimelineFrame } from "../types";

export async function fetchReplayManifest(): Promise<ReplayManifestItem[]> {
  try {
    const res = await fetch("/runs/manifest.json");
    if (res.ok) {
      return (await res.json()) as ReplayManifestItem[];
    }
  } catch {
    // Fallback to API if static runs unavailable
  }
  const apiRes = await fetch("/api/runs");
  if (!apiRes.ok) {
    throw new Error("Could not load replay manifest");
  }
  return (await apiRes.json()) as ReplayManifestItem[];
}

export async function fetchAndDecodeReplay(filenameOrId: string): Promise<LoadedReplay> {
  const filename = filenameOrId.endsWith(".jsonl.gz")
    ? filenameOrId
    : `${filenameOrId}.jsonl.gz`;

  // Try static public/runs/*.jsonl.gz first (works with zero backend)
  let buf: ArrayBuffer | null = null;
  try {
    const res = await fetch(`/runs/${filename}`);
    if (res.ok) {
      buf = await res.arrayBuffer();
    }
  } catch {
    // ignore
  }

  if (buf) {
    // Some static hosts transparently decompress .gz (Content-Encoding: gzip); handle both
    const bytes = new Uint8Array(buf);
    const isGzip = bytes.length > 2 && bytes[0] === 0x1f && bytes[1] === 0x8b;
    const text = isGzip ? pako.ungzip(bytes, { to: "string" }) : new TextDecoder().decode(bytes);
    const lines = text.split("\n");
    let meta: Partial<LoadedReplay> = {};
    const timeline: TimelineFrame[] = [];
    for (const line of lines) {
      if (!line.trim()) continue;
      const obj = JSON.parse(line);
      if (obj.type === "meta") {
        meta = obj;
      } else if (obj.type === "frame") {
        timeline.push(obj as TimelineFrame);
      }
    }
    return {
      scenario: meta.scenario ?? "full_blackout",
      kex_mode: meta.kex_mode ?? "hybrid",
      num_onus: meta.num_onus ?? 1024,
      seed: meta.seed ?? 42,
      fast_mode: Boolean(meta.fast_mode),
      sampled_real_crypto_onus: meta.sampled_real_crypto_onus ?? 0,
      assumptions: meta.assumptions ?? [],
      topology: meta.topology ?? [],
      security_events: meta.security_events ?? [],
      inspector_traces: meta.inspector_traces ?? { naive: {}, qrevive: {} },
      attacker_summary: meta.attacker_summary ?? null,
      timeline,
    };
  }

  // Fallback to backend JSON endpoint
  const id = filename.replace(".jsonl.gz", "");
  const res = await fetch(`/api/runs/${id}`);
  if (!res.ok) {
    throw new Error(`Failed to fetch replay ${filename}`);
  }
  return (await res.json()) as LoadedReplay;
}
