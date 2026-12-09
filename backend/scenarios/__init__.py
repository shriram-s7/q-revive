"""Scenario definitions and dual-OLT side-by-side simulation runner."""

from backend.scenarios.runner import DualRunResult, DualScenarioRunner
from backend.scenarios.scenarios import SCENARIO_CATALOG, ScenarioName

__all__ = [
    "DualRunResult",
    "DualScenarioRunner",
    "SCENARIO_CATALOG",
    "ScenarioName",
]
