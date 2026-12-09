"""FastAPI + WebSocket server for Q-Revive live emulation and replay serving."""

from __future__ import annotations

import asyncio
import contextlib
import json
import random
from dataclasses import asdict
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel

from backend.attacker import FutureQuantumOracle
from backend.controller.policies import PolicyConfig, get_model_assumptions
from backend.crypto import FullKexMode, PQC_BACKEND, get_pqc_info
from backend.emu.params import BenchParams
from backend.export.recorder import DEFAULT_RUNS_DIR, load_run_from_gzip
from backend.scenarios import DualScenarioRunner, SCENARIO_CATALOG, ScenarioName

app = FastAPI(title="Q-Revive Emulation API", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class StartSimRequest(BaseModel):
    scenario: str = ScenarioName.FULL_BLACKOUT.value
    kex_mode: str = FullKexMode.HYBRID.value
    num_onus: int = 1024
    seed: int = 42
    speed: float = 2.0
    tap_port_id: Optional[int] = 0
    policy: Optional[dict[str, Any]] = None


class SpeedRequest(BaseModel):
    speed: float


class TapConfigRequest(BaseModel):
    port_id: Optional[int] = 0
    recording: Optional[bool] = None


class _LiveManager:
    def __init__(self) -> None:
        self.bench = BenchParams.load()
        self.policy = PolicyConfig()
        self.runner: Optional[DualScenarioRunner] = None
        self.task: Optional[asyncio.Task[None]] = None
        self.speed: float = 2.0
        self.running: bool = False
        self.paused: bool = False
        self.clients: set[WebSocket] = set()
        self.last_meta: Optional[dict[str, Any]] = None
        self.last_frame: Optional[dict[str, Any]] = None
        self.oracle_results: Optional[dict[str, Any]] = None
        self._cut_power_requested: bool = False

    async def broadcast(self, payload: dict[str, Any]) -> None:
        if not self.clients:
            return
        text = json.dumps(payload, separators=(",", ":"))
        dead: list[WebSocket] = []
        for ws in list(self.clients):
            try:
                await ws.send_text(text)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.clients.discard(ws)

    async def stop(self) -> None:
        self.running = False
        if self.task is not None and not self.task.done():
            self.task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self.task
        self.task = None

    async def start(self, req: StartSimRequest) -> dict[str, Any]:
        await self.stop()
        if req.policy:
            self.policy = PolicyConfig.from_dict({**self.policy.to_dict(), **req.policy})
        self.speed = max(0.5, min(8.0, float(req.speed)))
        self.paused = False
        self._cut_power_requested = False
        self.oracle_results = None

        num_onus = max(64, min(50_000, int(req.num_onus)))
        self.runner = DualScenarioRunner(
            scenario=req.scenario,
            kex_mode=req.kex_mode,
            num_onus=num_onus,
            seed=req.seed,
            policy=self.policy,
            bench=self.bench,
            tap_port_id=req.tap_port_id,
        )

        meta = {
            "type": "meta",
            "mode": "live",
            "scenario": self.runner.scenario.value,
            "kex_mode": self.runner.kex_mode.value,
            "num_onus": self.runner.num_onus,
            "seed": self.runner.seed,
            "fast_mode": self.runner.qrevive.fast_mode,
            "sampled_real_crypto_onus": self.runner.qrevive.sampled_real_crypto_count,
            "topology": self.runner._topology_snapshot(),
            "assumptions": get_model_assumptions(self.policy, self.bench.raw),
            "wire_comparison": {
                "full_kex_hybrid": self.bench.msg_sizes["full_kex_hybrid_psk"],
                "full_kex_classical": self.bench.msg_sizes["full_kex_classical_psk"],
                "resume": self.bench.msg_sizes["resume"],
            },
        }
        self.last_meta = meta
        self.running = True
        await self.broadcast(meta)
        self.task = asyncio.create_task(self._run_loop())
        return {
            "started": True,
            "scenario": self.runner.scenario.value,
            "kex_mode": self.runner.kex_mode.value,
            "num_onus": self.runner.num_onus,
            "fast_mode": self.runner.qrevive.fast_mode,
        }

    async def _run_loop(self) -> None:
        runner = self.runner
        if runner is None:
            return

        try:
            if runner.scenario == ScenarioName.ATTACKER_RUN:
                res = await asyncio.to_thread(runner.run)
                self.oracle_results = res.attacker_summary
                for frame in res.timeline:
                    if not self.running:
                        break
                    while self.paused and self.running:
                        await asyncio.sleep(0.1)
                    msg = {"type": "frame", **frame}
                    self.last_frame = msg
                    await self.broadcast(msg)
                    await asyncio.sleep(runner.snapshot_interval_s / max(0.5, self.speed))
                await self.broadcast(
                    {
                        "type": "complete",
                        "naive_metrics": asdict(res.naive_metrics),
                        "qrevive_metrics": asdict(res.qrevive_metrics),
                        "attacker_summary": res.attacker_summary,
                    }
                )
                self.running = False
                return

            min_end_t = runner._setup_scenario()
            t = 0.0
            replay_injected = False
            prev_sec_idx = 0
            prev_n_states = ["offline"] * runner.num_onus
            prev_q_states = ["offline"] * runner.num_onus
            cut_rng = random.Random(runner.seed + 555)

            while self.running and t <= runner.max_sim_time_s:
                while self.paused and self.running:
                    await asyncio.sleep(0.1)
                if not self.running:
                    break

                if self._cut_power_requested:
                    self._cut_power_requested = False
                    for i in range(runner.num_onus):
                        runner.naive.onu_list[i].power_down()
                        runner.qrevive.onu_list[i].power_down()
                        t_up = t + cut_rng.uniform(0.05, 3.0)
                        runner.naive.onu_list[i].power_up(at_time=t_up)
                        runner.qrevive.onu_list[i].power_up(at_time=t_up)
                    min_end_t = max(min_end_t, t + 3.5)

                t = round(t + runner.snapshot_interval_s, 4)
                # Run discrete-event step off-loop if fleet is large so FastAPI stays responsive
                if runner.num_onus > 2000:
                    await asyncio.to_thread(runner.naive.clock.run_until, t)
                    await asyncio.to_thread(runner.qrevive.clock.run_until, t)
                else:
                    runner.naive.clock.run_until(t)
                    runner.qrevive.clock.run_until(t)

                runner._step_dataplane_traffic(runner.naive, t)
                runner._step_dataplane_traffic(runner.qrevive, t)

                if (
                    runner.scenario == ScenarioName.ATTACK_REPLAY
                    and not replay_injected
                    and t >= min_end_t
                    and runner.qrevive.captured_resume_resps
                ):
                    replay_injected = True
                    for cid, raw in runner.qrevive.captured_resume_resps[:10]:
                        runner.qrevive.inject_replay_resume_resp(cid, raw)

                n_mps, n_bps = runner.naive.channel.sample_rates()
                q_mps, q_bps = runner.qrevive.channel.sample_rates()
                n_cpu = runner.naive.cpu_pool.sample_utilization_pct()
                q_cpu = runner.qrevive.cpu_pool.sample_utilization_pct()

                n_deltas: list[list[Any]] = []
                q_deltas: list[list[Any]] = []
                for idx in range(runner.num_onus):
                    ns = runner.naive.onu_list[idx].state
                    if ns != prev_n_states[idx]:
                        prev_n_states[idx] = ns
                        n_deltas.append([idx, ns])
                    qs = runner.qrevive.onu_list[idx].state
                    if qs != prev_q_states[idx]:
                        prev_q_states[idx] = qs
                        q_deltas.append([idx, qs])

                new_sec = runner.qrevive.security_events[prev_sec_idx:]
                prev_sec_idx = len(runner.qrevive.security_events)

                frame = {
                    "type": "frame",
                    "t": t,
                    "naive": {
                        **asdict(runner.naive.snapshot_metrics()),
                        "mps": round(n_mps, 1),
                        "bps": round(n_bps, 1),
                        "cpu_pct": round(n_cpu, 1),
                        "deltas": n_deltas,
                        "pulses": runner._pulses_naive[:40],
                    },
                    "qrevive": {
                        **asdict(runner.qrevive.snapshot_metrics()),
                        "mps": round(q_mps, 1),
                        "bps": round(q_bps, 1),
                        "cpu_pct": round(q_cpu, 1),
                        "deltas": q_deltas,
                        "pulses": runner._pulses_qrevive[:40],
                    },
                    "security_events": new_sec,
                }
                runner._pulses_naive.clear()
                runner._pulses_qrevive.clear()
                self.last_frame = frame
                await self.broadcast(frame)

                if (
                    t >= min_end_t
                    and runner.naive.all_encrypted()
                    and runner.qrevive.all_encrypted()
                    and (runner.scenario != ScenarioName.ATTACK_REPLAY or replay_injected)
                ):
                    break

                await asyncio.sleep(runner.snapshot_interval_s / max(0.5, self.speed))

            await self.broadcast(
                {
                    "type": "complete",
                    "naive_metrics": asdict(runner.naive.snapshot_metrics()),
                    "qrevive_metrics": asdict(runner.qrevive.snapshot_metrics()),
                }
            )
        finally:
            self.running = False


manager = _LiveManager()


@app.get("/api/health")
def health() -> dict[str, Any]:
    info = get_pqc_info()
    return {
        "status": "ok",
        "pqc_backend": PQC_BACKEND,
        "mlkem_ek_bytes": info.mlkem_ek_size,
        "mlkem_ct_bytes": info.mlkem_ct_size,
        "running": manager.running,
    }


@app.get("/api/params")
def get_params() -> dict[str, Any]:
    return {
        "bench": manager.bench.raw,
        "policy": manager.policy.to_dict(),
        "assumptions": get_model_assumptions(manager.policy, manager.bench.raw),
    }


@app.get("/api/scenarios")
def get_scenarios() -> list[dict[str, str]]:
    return SCENARIO_CATALOG


@app.get("/api/policy")
def get_policy() -> dict[str, Any]:
    return manager.policy.to_dict()


@app.post("/api/policy")
def update_policy(updates: dict[str, Any]) -> dict[str, Any]:
    manager.policy = PolicyConfig.from_dict({**manager.policy.to_dict(), **updates})
    return {
        "policy": manager.policy.to_dict(),
        "assumptions": get_model_assumptions(manager.policy, manager.bench.raw),
    }


@app.get("/api/runs")
def list_runs() -> list[dict[str, Any]]:
    manifest = DEFAULT_RUNS_DIR / "manifest.json"
    if manifest.exists():
        return json.loads(manifest.read_text(encoding="utf-8"))
    return [
        {"id": p.name.replace(".jsonl.gz", ""), "filename": p.name}
        for p in sorted(DEFAULT_RUNS_DIR.glob("*.jsonl.gz"))
    ]


@app.get("/api/runs/{run_id}")
def get_run(run_id: str, format: str = Query("json")) -> Any:
    safe_id = Path(run_id).name.replace(".jsonl.gz", "")
    gz_path = DEFAULT_RUNS_DIR / f"{safe_id}.jsonl.gz"
    if not gz_path.exists():
        raise HTTPException(status_code=404, detail=f"Replay '{safe_id}' not found")
    if format == "gzip":
        return FileResponse(gz_path, media_type="application/gzip", filename=gz_path.name)
    return load_run_from_gzip(gz_path)


@app.post("/api/simulation/start")
async def start_simulation(req: StartSimRequest) -> dict[str, Any]:
    return await manager.start(req)


@app.post("/api/simulation/stop")
async def stop_simulation() -> dict[str, bool]:
    await manager.stop()
    return {"stopped": True}


@app.post("/api/simulation/speed")
def set_speed(req: SpeedRequest) -> dict[str, float]:
    manager.speed = max(0.5, min(8.0, req.speed))
    return {"speed": manager.speed}


@app.post("/api/simulation/pause")
def toggle_pause(paused: Optional[bool] = None) -> dict[str, bool]:
    manager.paused = (not manager.paused) if paused is None else bool(paused)
    return {"paused": manager.paused}


@app.post("/api/simulation/cut_power")
def cut_power() -> dict[str, bool]:
    if not manager.running:
        return {"queued": False}
    manager._cut_power_requested = True
    return {"queued": True}


@app.get("/api/onus")
def get_onus(
    q: str = "",
    tier: Optional[int] = None,
    side: str = "qrevive",
    limit: int = 100,
) -> dict[str, Any]:
    runner = manager.runner
    if runner is None:
        return {"total": 0, "items": []}
    olt = runner.qrevive if side == "qrevive" else runner.naive
    items: list[dict[str, Any]] = []
    q_low = q.strip().lower()
    for onu in olt.onu_list:
        if q_low and q_low not in onu.onu_id.lower():
            continue
        if tier is not None and int(onu.tier) != tier:
            continue
        items.append(
            {
                "onu_id": onu.onu_id,
                "port_id": onu.port_id,
                "tier": int(onu.tier),
                "state": onu.state,
                "epoch": onu.epoch,
                "rs_expiry": round(onu.rs_expiry, 1),
                "last_method": onu.last_method,
                "retries": onu.retries,
                "real_crypto": onu.real_crypto,
            }
        )
        if len(items) >= limit:
            break
    return {"total": olt.num_onus, "items": items}


@app.get("/api/inspect/{onu_id}")
def inspect_onu(onu_id: str) -> dict[str, Any]:
    runner = manager.runner
    if runner is None:
        raise HTTPException(status_code=404, detail="No active simulation")
    if onu_id not in runner.qrevive.onus:
        raise HTTPException(status_code=404, detail=f"Unknown ONU {onu_id}")
    q_onu = runner.qrevive.onus[onu_id]
    n_onu = runner.naive.onus[onu_id]
    return {
        "onu_id": onu_id,
        "port_id": q_onu.port_id,
        "tier": int(q_onu.tier),
        "naive_state": n_onu.state,
        "qrevive_state": q_onu.state,
        "naive_trace": runner._traces_naive.get(onu_id, []),
        "qrevive_trace": runner._traces_qrevive.get(onu_id, []),
        "wire_comparison": {
            "full_kex_hybrid": manager.bench.msg_sizes["full_kex_hybrid_psk"],
            "full_kex_classical": manager.bench.msg_sizes["full_kex_classical_psk"],
            "resume": manager.bench.msg_sizes["resume"],
        },
    }


@app.post("/api/attacker/tap")
def configure_tap(req: TapConfigRequest) -> dict[str, Any]:
    runner = manager.runner
    if runner is None:
        raise HTTPException(status_code=400, detail="Start a simulation before tapping")
    runner.tap.target_port_id = req.port_id
    if req.recording is not None:
        runner.tap.recording = req.recording
    return runner.tap.stats()


@app.get("/api/attacker/status")
def attacker_status() -> dict[str, Any]:
    runner = manager.runner
    if runner is None:
        return {"active": False, "tap": None, "oracle": manager.oracle_results}
    return {
        "active": True,
        "tap": runner.tap.stats(),
        "oracle": manager.oracle_results,
    }


@app.post("/api/attacker/oracle")
def run_quantum_oracle() -> dict[str, Any]:
    runner = manager.runner
    if runner is None:
        raise HTTPException(status_code=400, detail="No active simulation to analyze")
    oracle = FutureQuantumOracle(runner.tap, runner.debug_store)
    results = oracle.analyze()
    summary = {
        "oracle_label": oracle.LABEL,
        "tap": runner.tap.stats(),
        "results": [r.to_dict() for r in results],
        "decrypted_count": sum(1 for r in results if r.status == "DECRYPTED"),
        "locked_count": sum(1 for r in results if r.status == "LOCKED"),
    }
    manager.oracle_results = summary
    return summary


@app.websocket("/ws/live")
async def ws_live(websocket: WebSocket) -> None:
    await websocket.accept()
    manager.clients.add(websocket)
    try:
        if manager.last_meta is not None:
            await websocket.send_text(json.dumps(manager.last_meta, separators=(",", ":")))
        if manager.last_frame is not None:
            await websocket.send_text(json.dumps(manager.last_frame, separators=(",", ":")))
        while True:
            raw = await websocket.receive_text()
            try:
                cmd = json.loads(raw)
            except Exception:
                continue
            action = cmd.get("action")
            if action == "set_speed" and "speed" in cmd:
                manager.speed = max(0.5, min(8.0, float(cmd["speed"])))
            elif action == "cut_power":
                manager._cut_power_requested = True
            elif action == "pause":
                manager.paused = bool(cmd.get("paused", not manager.paused))
            elif action == "stop":
                await manager.stop()
    except WebSocketDisconnect:
        manager.clients.discard(websocket)
    except Exception:
        manager.clients.discard(websocket)
