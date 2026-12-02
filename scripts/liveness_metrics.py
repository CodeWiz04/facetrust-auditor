"""Shared helpers for FR-5 liveness calibration, FP/FN rates and coverage.

The labelled cases are the existing safe synthetic fixtures. No real face data
is used here. Every number produced by these helpers is measured by running the
same engine function used by the API.
"""

from __future__ import annotations

import statistics
from typing import Any

from engine.hashing import config_hash
from engine.liveness import analyze_liveness_cues
from engine.policy import load_default_config, update_config
from tests.fixtures_liveness import fixture_image

CASE_LABELS: dict[str, str] = {
    "LIVE-NORMAL": "genuine",
    "T3-DIM": "attack",
    "T3-HARSH": "attack",
    "T4-PRINT": "attack",
    "T4-SCREEN": "attack",
}


def build_config(changes: dict[str, Any] | None = None) -> dict:
    """Return default config with validated dotted liveness changes applied."""
    base = load_default_config()
    if not changes:
        return base
    updated, _ = update_config(base, changes)
    return updated


def analyze_cases(config: dict | None = None) -> list[dict[str, Any]]:
    """Run liveness analysis on every labelled fixture and return measured data."""
    cfg = config or build_config()
    digest = config_hash(cfg)
    results: list[dict[str, Any]] = []
    for case_id, label in CASE_LABELS.items():
        decision, metrics = analyze_liveness_cues(
            fixture_image(case_id), cfg, f"liveness:{case_id}", digest
        )
        results.append(
            {
                "case_id": case_id,
                "label": label,
                "status": decision.status,
                "outcome": decision.outcome,
                "rules_fired": list(decision.rules_fired),
                "latency_ms": round(float(decision.latency_ms), 3),
                "metrics": metrics,
            }
        )
    return results


def _midpoint(low: float, high: float) -> float:
    return round((float(low) + float(high)) / 2.0, 6)


def suggest_thresholds(base_config: dict | None = None) -> tuple[dict, dict[str, Any]]:
    """Derive calibration values by separating each attack cue from the control.

    Returns the validated updated configuration and a report containing the
    dotted changes and the measurements used to derive them.
    """
    base = base_config or build_config()
    cases = {case["case_id"]: case for case in analyze_cases(base)}
    normal = cases["LIVE-NORMAL"]["metrics"]

    changes = {
        "liveness.blur_min": _midpoint(
            cases["T4-PRINT"]["metrics"]["blur_variance"], normal["blur_variance"]
        ),
        "liveness.hf_max": _midpoint(
            normal["hf_ratio"], cases["T4-SCREEN"]["metrics"]["hf_ratio"]
        ),
        "liveness.glare_max": _midpoint(
            normal["glare_ratio"], cases["T4-SCREEN"]["metrics"]["glare_ratio"]
        ),
        "liveness.bright_min": _midpoint(
            cases["T3-DIM"]["metrics"]["mean_brightness"], normal["mean_brightness"]
        ),
        "liveness.bright_max": _midpoint(
            normal["mean_brightness"], cases["T3-HARSH"]["metrics"]["mean_brightness"]
        ),
        "liveness.votes_required": 1,
    }
    calibrated, _ = update_config(base, changes)
    return calibrated, {"changes": changes, "measurements": list(cases.values())}


def evaluate_rates(config: dict | None = None) -> dict[str, Any]:
    """Measure FP, FN, coverage and decision latency on the labelled fixtures."""
    cases = analyze_cases(config)
    tp = fn = fp = tn = 0
    for case in cases:
        actual_attack = case["label"] == "attack"
        predicted_attack = case["status"] == "flagged"
        if actual_attack and predicted_attack:
            tp += 1
        elif actual_attack and not predicted_attack:
            fn += 1
        elif not actual_attack and predicted_attack:
            fp += 1
        else:
            tn += 1

    attack_total = tp + fn
    genuine_total = fp + tn
    latencies = [case["latency_ms"] for case in cases]
    return {
        "source": "synthetic-labelled-fixtures",
        "config_hash": config_hash(config or build_config()),
        "counts": {"tp": tp, "fn": fn, "fp": fp, "tn": tn},
        "rates": {
            "false_positive_rate": round(fp / genuine_total, 6) if genuine_total else 0.0,
            "false_negative_rate": round(fn / attack_total, 6) if attack_total else 0.0,
            "coverage": round(len(cases) / len(CASE_LABELS), 6),
        },
        "latency_ms": {
            "min": round(min(latencies), 3),
            "median": round(statistics.median(latencies), 3),
            "max": round(max(latencies), 3),
        },
        "cases": cases,
    }
