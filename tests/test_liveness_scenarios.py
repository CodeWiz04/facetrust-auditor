"""FR-5 evaluation scenarios: T3 lighting variation and T4 replay attacks.

These tests use the safe synthetic fixtures in tests/fixtures_liveness.py and
prove that T3/T4 classification follows policy-tunable config["liveness"]
thresholds rather than hard-coded values.
"""

from __future__ import annotations

import pytest

from engine.liveness import (
    NORMAL_TAG,
    T3_TAG,
    T4_TAG,
    analyze_liveness_cues,
    compute_fft_hf_ratio,
    compute_laplacian_variance,
)
from engine.policy import load_default_config
from tests.fixtures_liveness import (
    dim_lighting_image,
    harsh_lighting_image,
    live_normal_image,
    printed_image,
    png_bytes,
    screen_replay_image,
    tuned_config,
)


@pytest.fixture()
def base_config() -> dict:
    return load_default_config()


def _analyze(image, config, ref: str):
    return analyze_liveness_cues(
        image,
        config=config,
        input_ref=f"sha256:fixture:{ref}",
        config_hash="fixture-config-hash",
    )


def test_t3_normal_lighting_control_is_explainable(base_config):
    decision, metrics = _analyze(live_normal_image(), base_config, "live-normal")

    assert decision.status == "completed"
    assert decision.outcome == "GENUINE_LIVE_SAMPLE"
    assert "LIV-TOO-DARK" not in decision.rules_fired
    assert "LIV-TOO-BRIGHT" not in decision.rules_fired
    assert any(NORMAL_TAG in reason for reason in decision.reasons)
    assert metrics["liveness_score"] >= 0.75


def test_t3_dim_lighting_is_flagged_with_tuned_policy(base_config):
    config = tuned_config(base_config, {
        "liveness.bright_min": 60.0,
        "liveness.votes_required": 1,
    })
    decision, metrics = _analyze(dim_lighting_image(), config, "t3-dim")

    assert "LIV-TOO-DARK" in decision.rules_fired
    assert "LIV-BLURRY" not in decision.rules_fired
    assert metrics["mean_brightness"] < config["liveness"]["bright_min"]
    assert decision.status == "flagged"
    assert decision.outcome == "LIGHTING_VARIATION_DETECTED"
    assert any(T3_TAG in reason for reason in decision.reasons)


def test_t3_harsh_lighting_is_flagged_with_tuned_policy(base_config):
    config = tuned_config(base_config, {
        "liveness.bright_max": 200.0,
        "liveness.votes_required": 1,
    })
    decision, metrics = _analyze(harsh_lighting_image(), config, "t3-harsh")

    assert "LIV-TOO-BRIGHT" in decision.rules_fired
    assert "LIV-GLARE-DETECTED" not in decision.rules_fired
    assert metrics["mean_brightness"] > config["liveness"]["bright_max"]
    assert decision.status == "flagged"
    assert decision.outcome == "LIGHTING_VARIATION_DETECTED"
    assert any(T3_TAG in reason for reason in decision.reasons)


def test_t4_printed_image_is_flagged_as_presentation_attack(base_config):
    decision, metrics = _analyze(printed_image(), base_config, "t4-print")

    assert "LIV-BLURRY" in decision.rules_fired
    assert metrics["blur_variance"] < base_config["liveness"]["blur_min"]
    assert decision.status == "flagged"
    assert decision.outcome == "PRESENTATION_ATTACK_DETECTED"
    assert any(T4_TAG in reason for reason in decision.reasons)


def test_t4_screen_replay_is_flagged_with_tuned_frequency_policy(base_config):
    image = screen_replay_image()
    gray = 0.299 * image[:, :, 0] + 0.587 * image[:, :, 1] + 0.114 * image[:, :, 2]
    measured_hf = compute_fft_hf_ratio(gray)
    measured_blur = compute_laplacian_variance(gray)

    assert measured_blur >= base_config["liveness"]["blur_min"]

    config = tuned_config(base_config, {
        "liveness.hf_max": round(max(0.05, measured_hf - 0.05), 4),
        "liveness.glare_max": 0.01,
    })
    decision, metrics = _analyze(image, config, "t4-screen")

    assert "LIV-SCREEN-MOIRE" in decision.rules_fired
    assert "LIV-GLARE-DETECTED" in decision.rules_fired
    assert metrics["hf_ratio"] > config["liveness"]["hf_max"]
    assert metrics["glare_ratio"] > config["liveness"]["glare_max"]
    assert decision.status == "flagged"
    assert decision.outcome == "PRESENTATION_ATTACK_DETECTED"
    assert any(T4_TAG in reason for reason in decision.reasons)


def test_t4_threshold_change_is_policy_driven(base_config):
    image = screen_replay_image()
    gray = 0.299 * image[:, :, 0] + 0.587 * image[:, :, 1] + 0.114 * image[:, :, 2]
    measured_hf = compute_fft_hf_ratio(gray)

    lax = tuned_config(base_config, {"liveness.hf_max": 1.0, "liveness.glare_max": 1.0})
    strict = tuned_config(base_config, {
        "liveness.hf_max": round(max(0.05, measured_hf - 0.05), 4),
        "liveness.glare_max": 0.01,
    })

    lax_decision, _ = _analyze(image, lax, "t4-lax")
    strict_decision, _ = _analyze(image, strict, "t4-strict")

    assert "LIV-SCREEN-MOIRE" not in lax_decision.rules_fired
    assert "LIV-GLARE-DETECTED" not in lax_decision.rules_fired
    assert "LIV-SCREEN-MOIRE" in strict_decision.rules_fired
    assert "LIV-GLARE-DETECTED" in strict_decision.rules_fired


@pytest.mark.parametrize("fixture_id", [
    "LIVE-NORMAL", "T3-DIM", "T3-HARSH", "T4-PRINT", "T4-SCREEN",
])
def test_fixture_bytes_are_valid_png(fixture_id):
    from tests.fixtures_liveness import fixture_image

    data = png_bytes(fixture_image(fixture_id))
    assert data.startswith(b"\x89PNG\r\n\x1a\n")
    assert len(data) > 1024
