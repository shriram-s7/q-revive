"""SQLite-backed Resumption Secret (RS) and policy persistence store (Altiplano-like controller DB)."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

from backend.controller.policies import PolicyConfig


@dataclass(frozen=True)
class StoredOnuState:
    onu_id: str
    port_id: int
    tier: int
    resumption_secret: Optional[bytes]
    epoch: int
    rs_expiry: float
    kex_mode: str
    auth_mode: str
    last_method: str
    updated_at: float


class RsStore:
    """SQLite store surviving OLT reboots so RESUME remains functional."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS onu_rs (
                onu_id TEXT PRIMARY KEY,
                port_id INTEGER NOT NULL,
                tier INTEGER NOT NULL,
                rs_blob BLOB,
                epoch INTEGER NOT NULL,
                rs_expiry REAL NOT NULL,
                kex_mode TEXT NOT NULL,
                auth_mode TEXT NOT NULL,
                last_method TEXT NOT NULL,
                updated_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS controller_policy (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                policy_json TEXT NOT NULL
            );
            """
        )
        self._conn.commit()

    def save_policy(self, policy: PolicyConfig) -> None:
        self._conn.execute(
            """
            INSERT INTO controller_policy (id, policy_json) VALUES (1, ?)
            ON CONFLICT(id) DO UPDATE SET policy_json = excluded.policy_json
            """,
            (json.dumps(policy.to_dict()),),
        )
        self._conn.commit()

    def load_policy(self) -> Optional[PolicyConfig]:
        cur = self._conn.execute("SELECT policy_json FROM controller_policy WHERE id = 1")
        row = cur.fetchone()
        if not row:
            return None
        return PolicyConfig.from_dict(json.loads(row[0]))

    def save_onu_state(self, state: StoredOnuState) -> None:
        self._conn.execute(
            """
            INSERT INTO onu_rs (
                onu_id, port_id, tier, rs_blob, epoch, rs_expiry,
                kex_mode, auth_mode, last_method, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(onu_id) DO UPDATE SET
                port_id = excluded.port_id,
                tier = excluded.tier,
                rs_blob = excluded.rs_blob,
                epoch = excluded.epoch,
                rs_expiry = excluded.rs_expiry,
                kex_mode = excluded.kex_mode,
                auth_mode = excluded.auth_mode,
                last_method = excluded.last_method,
                updated_at = excluded.updated_at
            """,
            (
                state.onu_id,
                state.port_id,
                state.tier,
                state.resumption_secret,
                state.epoch,
                state.rs_expiry,
                state.kex_mode,
                state.auth_mode,
                state.last_method,
                state.updated_at,
            ),
        )
        self._conn.commit()

    def batch_save(self, states: Iterable[StoredOnuState]) -> None:
        rows = [
            (
                s.onu_id,
                s.port_id,
                s.tier,
                s.resumption_secret,
                s.epoch,
                s.rs_expiry,
                s.kex_mode,
                s.auth_mode,
                s.last_method,
                s.updated_at,
            )
            for s in states
        ]
        self._conn.executemany(
            """
            INSERT INTO onu_rs (
                onu_id, port_id, tier, rs_blob, epoch, rs_expiry,
                kex_mode, auth_mode, last_method, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(onu_id) DO UPDATE SET
                port_id = excluded.port_id,
                tier = excluded.tier,
                rs_blob = excluded.rs_blob,
                epoch = excluded.epoch,
                rs_expiry = excluded.rs_expiry,
                kex_mode = excluded.kex_mode,
                auth_mode = excluded.auth_mode,
                last_method = excluded.last_method,
                updated_at = excluded.updated_at
            """,
            rows,
        )
        self._conn.commit()

    def load_onu(self, onu_id: str) -> Optional[StoredOnuState]:
        cur = self._conn.execute(
            """
            SELECT onu_id, port_id, tier, rs_blob, epoch, rs_expiry,
                   kex_mode, auth_mode, last_method, updated_at
            FROM onu_rs WHERE onu_id = ?
            """,
            (onu_id,),
        )
        row = cur.fetchone()
        if not row:
            return None
        return StoredOnuState(
            onu_id=row[0],
            port_id=row[1],
            tier=row[2],
            resumption_secret=bytes(row[3]) if row[3] is not None else None,
            epoch=row[4],
            rs_expiry=row[5],
            kex_mode=row[6],
            auth_mode=row[7],
            last_method=row[8],
            updated_at=row[9],
        )

    def load_all(self) -> dict[str, StoredOnuState]:
        cur = self._conn.execute(
            """
            SELECT onu_id, port_id, tier, rs_blob, epoch, rs_expiry,
                   kex_mode, auth_mode, last_method, updated_at
            FROM onu_rs
            """
        )
        out: dict[str, StoredOnuState] = {}
        for row in cur.fetchall():
            out[row[0]] = StoredOnuState(
                onu_id=row[0],
                port_id=row[1],
                tier=row[2],
                resumption_secret=bytes(row[3]) if row[3] is not None else None,
                epoch=row[4],
                rs_expiry=row[5],
                kex_mode=row[6],
                auth_mode=row[7],
                last_method=row[8],
                updated_at=row[9],
            )
        return out

    def clear(self) -> None:
        self._conn.execute("DELETE FROM onu_rs")
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()
