"""Tests for measured FR-5 liveness threshold calibration."""

from __future__ import annotations

from engine.policy import TUNABLES, load_default_config
from scripts.liveness_metrics import analyze_cases, suggest_thresholds


def test_suggested_changes_are_valid_policy_tunables():
    calibrated, report = suggest_thresholds()
    changes = report["changes"]

    assert set(changes) <= set(TUNABLES)
    assert changes["liveness.votes_required"] == 1
    assert calibrated["liveness"]["votes_required"] == 1
    assert calibrated["liveness"]["blur_min"] > 0


def test_calibrated_policy_flags_each_attack_and_passes_control():
    calibrated, _ = suggest_thresholds()
    cases = {case["case_id"]: case for case in analyze_cases(calibrated)}

    assert cases["LIVE-NORMAL"]["status"] == "completed"
    for case_id in ("T3-DIM", "T3-HARSH", "T4-PRINT", "T4-SCREEN"):
        assert cases[case_id]["status"] == "flagged", case_id


def test_calibration_is_reproducible_from_default_config():
    first, _ = suggest_thresholds()
    second, _ = suggest_thresholds(load_default_config())
    assert first["liveness"] == second["liveness"]
