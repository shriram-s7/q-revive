"""Scenario catalog (Section 6.5)."""

from __future__ import annotations

from enum import Enum


class ScenarioName(str, Enum):
    FULL_BLACKOUT = "full_blackout"
    PARTIAL_BLACKOUT = "partial_blackout"
    FLAPPING_POWER = "flapping_power"
    OLT_REBOOT = "olt_reboot"
    MASS_FIRST_JOIN = "mass_first_join"
    ATTACK_REPLAY = "attack_replay"
    ATTACKER_RUN = "attacker_run"


SCENARIO_CATALOG: list[dict[str, str]] = [
    {
        "id": ScenarioName.FULL_BLACKOUT.value,
        "name": "Full Blackout",
        "description": "All ONUs lose power; power returns with a 0-3 s random spread.",
    },
    {
        "id": ScenarioName.PARTIAL_BLACKOUT.value,
        "name": "Partial Blackout",
        "description": "One PON port/neighbourhood loses power while other ports stay online.",
    },
    {
        "id": ScenarioName.FLAPPING_POWER.value,
        "name": "Flapping Power",
        "description": "Grid instability: power cycles on/off/on within 10 s.",
    },
    {
        "id": ScenarioName.OLT_REBOOT.value,
        "name": "OLT Reboot",
        "description": "OLT restarts; Q-Revive restores RS from controller SQLite DB and resumes.",
    },
    {
        "id": ScenarioName.MASS_FIRST_JOIN.value,
        "name": "Mass First-Join",
        "description": "Fresh ONUs with no stored RS; all exchanges run FULL_KEX.",
    },
    {
        "id": ScenarioName.ATTACK_REPLAY.value,
        "name": "Attack: Replay",
        "description": "Recorded RESUME_RESP messages are replayed and rejected.",
    },
    {
        "id": ScenarioName.ATTACKER_RUN.value,
        "name": "Attacker: Harvest & Quantum Oracle",
        "description": "Passive fibre tap records classical, hybrid, and resumed traffic for oracle analysis.",
    },
]
