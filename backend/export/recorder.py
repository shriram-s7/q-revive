"""Compressed replay export (`runs/*.jsonl.gz`) and static bundle manifest generator."""

from __future__ import annotations

import gzip
import json
import shutil
from dataclasses import asdict
from pathlib import Path
from typing import Any

from backend.crypto import FullKexMode
from backend.scenarios import DualRunResult, DualScenarioRunner, ScenarioName

DEFAULT_RUNS_DIR = Path(__file__).resolve().parents[2] / "runs"
DEFAULT_EXPORT_RESULTS = Path(__file__).resolve().parent / "results.json"


def export_run_to_gzip(result: DualRunResult, out_path: Path) -> Path:
    """Export a DualRunResult as streaming compressed JSONL (`*.jsonl.gz`)."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    meta = {
        "type": "meta",
        "scenario": result.scenario,
        "kex_mode": result.kex_mode,
        "num_onus": result.num_onus,
        "seed": result.seed,
        "fast_mode": result.fast_mode,
        "sampled_real_crypto_onus": result.sampled_real_crypto_onus,
        "naive_metrics": asdict(result.naive_metrics),
        "qrevive_metrics": asdict(result.qrevive_metrics),
        "assumptions": result.assumptions,
        "topology": result.topology,
        "security_events": result.security_events,
        "inspector_traces": result.inspector_traces,
        "attacker_summary": result.attacker_summary,
    }
    with gzip.open(out_path, "wt", encoding="utf-8", compresslevel=6) as gz:
        gz.write(json.dumps(meta, separators=(",", ":")) + "\n")
        for frame in result.timeline:
            row = {"type": "frame", **frame}
            gz.write(json.dumps(row, separators=(",", ":")) + "\n")
    return out_path


def load_run_from_gzip(path: Path) -> dict[str, Any]:
    """Load a compressed JSONL replay into a structured dict."""
    meta: dict[str, Any] = {}
    frames: list[dict[str, Any]] = []
    with gzip.open(path, "rt", encoding="utf-8") as gz:
        for line in gz:
            if not line.strip():
                continue
            obj = json.loads(line)
            if obj.get("type") == "meta":
                meta = obj
            elif obj.get("type") == "frame":
                frames.append(obj)
    meta["timeline"] = frames
    return meta


def generate_default_replays(
    runs_dir: Path = DEFAULT_RUNS_DIR,
    *,
    public_runs_dir: Path | None = None,
    results_json_path: Path = DEFAULT_EXPORT_RESULTS,
) -> list[dict[str, Any]]:
    """Generate and export the standard replay suite to `runs/*.jsonl.gz`."""
    runs_dir.mkdir(parents=True, exist_ok=True)

    specs: list[tuple[str, str, ScenarioName, FullKexMode, int, int]] = [
        (
            "full_blackout_classical",
            "Full Blackout (Classical X25519, 1024 ONUs)",
            ScenarioName.FULL_BLACKOUT,
            FullKexMode.CLASSICAL,
            1024,
            42,
        ),
        (
            "full_blackout_hybrid",
            "Full Blackout (Hybrid X25519 + ML-KEM-768, 1024 ONUs)",
            ScenarioName.FULL_BLACKOUT,
            FullKexMode.HYBRID,
            1024,
            42,
        ),
        (
            "attacker_run",
            "Attacker: Harvest-Now-Decrypt-Later + Quantum Oracle",
            ScenarioName.ATTACKER_RUN,
            FullKexMode.HYBRID,
            256,
            42,
        ),
        (
            "partial_blackout",
            "Partial Blackout (One Port, Hybrid PQC, 1024 ONUs)",
            ScenarioName.PARTIAL_BLACKOUT,
            FullKexMode.HYBRID,
            1024,
            42,
        ),
        (
            "flapping_power",
            "Flapping Power (Grid Instability 10s, Hybrid PQC, 1024 ONUs)",
            ScenarioName.FLAPPING_POWER,
            FullKexMode.HYBRID,
            1024,
            42,
        ),
        (
            "olt_reboot",
            "OLT Reboot (RS Restored via Controller SQLite DB, 512 ONUs)",
            ScenarioName.OLT_REBOOT,
            FullKexMode.HYBRID,
            512,
            42,
        ),
        (
            "mass_first_join",
            "Mass First-Join (No RS, Priority + Backoff, 512 ONUs)",
            ScenarioName.MASS_FIRST_JOIN,
            FullKexMode.HYBRID,
            512,
            42,
        ),
        (
            "attack_replay",
            "Attack: Replay RESUME_RESP Rejected (512 ONUs)",
            ScenarioName.ATTACK_REPLAY,
            FullKexMode.HYBRID,
            512,
            42,
        ),
    ]

    manifest: list[dict[str, Any]] = []
    summaries: list[dict[str, Any]] = []

    for run_id, title, scenario, kex_mode, num_onus, seed in specs:
        runner = DualScenarioRunner(
            scenario=scenario,
            kex_mode=kex_mode,
            num_onus=num_onus,
            seed=seed,
        )
        res = runner.run()
        filename = f"{run_id}.jsonl.gz"
        out_file = runs_dir / filename
        export_run_to_gzip(res, out_file)

        manifest.append(
            {
                "id": run_id,
                "title": title,
                "filename": filename,
                "scenario": res.scenario,
                "kex_mode": res.kex_mode,
                "num_onus": res.num_onus,
                "seed": res.seed,
                "size_kb": round(out_file.stat().st_size / 1024.0, 1),
                "naive_t100_s": res.naive_metrics.t100_s,
                "qrevive_t100_s": res.qrevive_metrics.t100_s,
                "qrevive_tier1_t100_s": res.qrevive_metrics.tier1_t100_s,
            }
        )
        summaries.append(res.to_summary_dict())

    manifest_path = runs_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    results_json_path.parent.mkdir(parents=True, exist_ok=True)
    results_json_path.write_text(json.dumps(summaries, indent=2), encoding="utf-8")

    if public_runs_dir is not None:
        public_runs_dir.mkdir(parents=True, exist_ok=True)
        for item in manifest:
            shutil.copy2(runs_dir / item["filename"], public_runs_dir / item["filename"])
        shutil.copy2(manifest_path, public_runs_dir / "manifest.json")

    return manifest


if __name__ == "__main__":
    items = generate_default_replays()
    for it in items:
        print(
            f"Exported {it['filename']:34s} ({it['size_kb']:6.1f} KB) | "
            f"Naive T100={it['naive_t100_s']}s vs Q-Revive T100={it['qrevive_t100_s']}s "
            f"(Tier1={it['qrevive_tier1_t100_s']}s)"
        )
