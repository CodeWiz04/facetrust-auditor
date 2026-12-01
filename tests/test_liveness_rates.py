"""Tests for FR-5 FP/FN, coverage and latency measurement."""

from __future__ import annotations

import json

from scripts.liveness_metrics import evaluate_rates, suggest_thresholds


def test_calibrated_rates_are_measured_without_error():
    calibrated, _ = suggest_thresholds()
    report = evaluate_rates(calibrated)

    assert report["counts"] == {"tp": 4, "fn": 0, "fp": 0, "tn": 1}
    assert report["rates"]["false_positive_rate"] == 0.0
    assert report["rates"]["false_negative_rate"] == 0.0
    assert report["rates"]["coverage"] == 1.0


def test_latency_summary_is_numeric_and_ordered():
    calibrated, _ = suggest_thresholds()
    latency = evaluate_rates(calibrated)["latency_ms"]

    assert 0 < latency["min"] <= latency["median"] <= latency["max"]


def test_report_is_json_serializable_and_contains_no_identifiers():
    calibrated, _ = suggest_thresholds()
    rendered = json.dumps(evaluate_rates(calibrated))

    assert "subject_id" not in rendered
    assert "consent_date" not in rendered
    assert "email" not in rendered
