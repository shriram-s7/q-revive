"""Harvest-now-decrypt-later passive fibre tap and simulated future quantum oracle."""

from backend.attacker.oracle import FutureQuantumOracle, OracleSessionResult
from backend.attacker.tap import PassiveFibreTap, SealedX25519DebugStore, TappedControlRecord

__all__ = [
    "FutureQuantumOracle",
    "OracleSessionResult",
    "PassiveFibreTap",
    "SealedX25519DebugStore",
    "TappedControlRecord",
]
