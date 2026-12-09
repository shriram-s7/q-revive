"""Milestone 6 tests: compressed replay export, FastAPI REST endpoints, and WebSocket stream."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from backend.api.app import app
from backend.crypto import FullKexMode
from backend.export.recorder import export_run_to_gzip, load_run_from_gzip
from backend.scenarios import DualScenarioRunner, ScenarioName


def test_export_and_load_jsonl_gz(tmp_path: Path) -> None:
    res = DualScenarioRunner(
        scenario=ScenarioName.FULL_BLACKOUT,
        kex_mode=FullKexMode.HYBRID,
        num_onus=128,
        seed=42,
    ).run()
    out_gz = tmp_path / "sample.jsonl.gz"
    export_run_to_gzip(res, out_gz)
    assert out_gz.exists()

    loaded = load_run_from_gzip(out_gz)
    assert loaded["scenario"] == "full_blackout"
    assert loaded["num_onus"] == 128
    assert len(loaded["topology"]) == 128
    assert len(loaded["timeline"]) == len(res.timeline)


def test_api_endpoints_and_live_ws() -> None:
    with TestClient(app) as client:
        r = client.get("/api/health")
        assert r.status_code == 200
        assert r.json()["status"] == "ok"

        r_params = client.get("/api/params")
        assert r_params.status_code == 200
        assert "assumptions" in r_params.json()

        r_scen = client.get("/api/scenarios")
        assert r_scen.status_code == 200
        assert len(r_scen.json()) >= 6

        r_pol = client.post("/api/policy", json={"loss_prob": 0.0})
        assert r_pol.status_code == 200
        assert r_pol.json()["policy"]["loss_prob"] == 0.0

        with client.websocket_connect("/ws/live") as ws:
            start_r = client.post(
                "/api/simulation/start",
                json={
                    "scenario": "full_blackout",
                    "kex_mode": "hybrid",
                    "num_onus": 64,
                    "seed": 7,
                    "speed": 8.0,
                },
            )
            assert start_r.status_code == 200
            meta = ws.receive_json()
            assert meta["type"] == "meta"
            assert meta["num_onus"] == 64

            saw_complete = False
            for _ in range(250):
                msg = ws.receive_json()
                if msg["type"] == "complete":
                    saw_complete = True
                    break
            assert saw_complete

        r_onus = client.get("/api/onus?limit=10")
        assert r_onus.status_code == 200
        assert len(r_onus.json()["items"]) == 10

        r_insp = client.get("/api/inspect/onu-00000")
        assert r_insp.status_code == 200
        assert "wire_comparison" in r_insp.json()
