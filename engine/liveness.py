"""Presentation-attack detection / basic liveness cues (FR-5, T3, T4).

Cues implemented with pure NumPy and standard libraries:

1. Blur & sharpness: variance of the discrete 2D Laplacian operator.
2. Frequency artifacts: 2D FFT high-frequency energy ratio (screen moire/grid).
3. Specular highlights: saturated glare pixel ratio (glossy screen reflection).
4. Dynamic range / brightness: mean luminance bounds.

T3 (lighting variation) and T4 (printed/screen replay) are reported explicitly in
the decision reasons. All cue thresholds come from ``config["liveness"]`` and are
policy-tunable through ``engine.policy.TUNABLES``; no magic threshold is added
here. The numeric metrics schema is unchanged so existing API responses remain
valid.
"""

from __future__ import annotations

import numpy as np

from .decision import Decision, Timer
from .errors import EngineError

# Reason tags make T3/T4 evidence explicit without adding new rule names.
T3_TAG = "T3-LIGHTING"
T4_TAG = "T4-PRESENTATION"
NORMAL_TAG = "NORMAL-LIVE"


def compute_laplacian_variance(gray: np.ndarray) -> float:
    """Discrete 2D Laplacian kernel [[0, 1, 0], [1, -4, 1], [0, 1, 0]] variance."""
    if gray.shape[0] < 3 or gray.shape[1] < 3:
        return 0.0
    laplacian = (
        -4.0 * gray[1:-1, 1:-1]
        + gray[:-2, 1:-1]
        + gray[2:, 1:-1]
        + gray[1:-1, :-2]
        + gray[1:-1, 2:]
    )
    return float(np.var(laplacian))


def compute_fft_hf_ratio(gray: np.ndarray) -> float:
    """Compute high-frequency energy ratio in the 2D FFT magnitude spectrum."""
    h, w = gray.shape
    f_transform = np.fft.fft2(gray)
    f_shift = np.fft.fftshift(f_transform)
    magnitude_spectrum = np.abs(f_shift)

    cy, cx = h // 2, w // 2
    r = max(1, min(h, w) // 8)
    y_idx, x_idx = np.ogrid[:h, :w]
    low_freq_mask = (y_idx - cy) ** 2 + (x_idx - cx) ** 2 <= r**2

    total_energy = float(np.sum(magnitude_spectrum))
    low_freq_energy = float(np.sum(magnitude_spectrum[low_freq_mask]))
    high_freq_energy = max(0.0, total_energy - low_freq_energy)
    return float(high_freq_energy / (total_energy + 1e-9))


def _classify_scenario(
    *,
    presentation_votes: int,
    lighting_votes: int,
    total_votes: int,
    votes_required: int,
) -> str:
    """Classify evidence as T3 lighting, T4 presentation attack, or normal."""
    if presentation_votes >= 1 and total_votes >= votes_required:
        return T4_TAG
    if lighting_votes >= 1:
        return T3_TAG
    return NORMAL_TAG


def analyze_liveness_cues(
    rgb: np.ndarray, config: dict, input_ref: str, config_hash: str
) -> tuple[Decision, dict[str, float]]:
    """Evaluate liveness cues on an RGB image array and return an explainable Decision."""
    if not isinstance(rgb, np.ndarray) or rgb.ndim != 3 or rgb.shape[2] != 3:
        raise EngineError("FILE-CORRUPT", "Liveness evaluation requires 3-channel RGB image")

    timer = Timer()
    lv_cfg = config.get("liveness", {})
    blur_min = float(lv_cfg.get("blur_min", 100.0))
    hf_max = float(lv_cfg.get("hf_max", 0.85))
    glare_max = float(lv_cfg.get("glare_max", 0.02))
    bright_min = float(lv_cfg.get("bright_min", 60.0))
    bright_max = float(lv_cfg.get("bright_max", 200.0))
    votes_required = int(lv_cfg.get("votes_required", 2))

    h, w, _ = rgb.shape
    total_pixels = float(h * w)

    gray = 0.299 * rgb[:, :, 0] + 0.587 * rgb[:, :, 1] + 0.114 * rgb[:, :, 2]

    blur_var = compute_laplacian_variance(gray)
    hf_ratio = compute_fft_hf_ratio(gray)
    saturated_pixels = int(
        np.sum((rgb[:, :, 0] >= 248) & (rgb[:, :, 1] >= 248) & (rgb[:, :, 2] >= 248))
    )
    glare_ratio = float(saturated_pixels / total_pixels)
    mean_bright = float(np.mean(gray))

    rules_fired: list[str] = []
    reasons: list[str] = []
    presentation_votes = 0
    lighting_votes = 0

    if blur_var < blur_min:
        rules_fired.append("LIV-BLURRY")
        presentation_votes += 1
        reasons.append(
            f"[{T4_TAG}] Image sharpness too low for live presentation "
            f"(Laplacian variance {blur_var:.1f} < threshold {blur_min:.1f})"
        )

    if hf_ratio > hf_max:
        rules_fired.append("LIV-SCREEN-MOIRE")
        presentation_votes += 1
        reasons.append(
            f"[{T4_TAG}] High-frequency periodic texture detected hinting at screen replay "
            f"(HF ratio {hf_ratio:.3f} > threshold {hf_max:.3f})"
        )

    if glare_ratio > glare_max:
        rules_fired.append("LIV-GLARE-DETECTED")
        presentation_votes += 1
        reasons.append(
            f"[{T4_TAG}] Excessive specular highlights detected on surface "
            f"(glare ratio {glare_ratio:.4f} > threshold {glare_max:.4f})"
        )

    if mean_bright < bright_min:
        rules_fired.append("LIV-TOO-DARK")
        lighting_votes += 1
        reasons.append(
            f"[{T3_TAG}] Image is underexposed for reliable verification "
            f"(mean brightness {mean_bright:.1f} < threshold {bright_min:.1f})"
        )
    elif mean_bright > bright_max:
        rules_fired.append("LIV-TOO-BRIGHT")
        lighting_votes += 1
        reasons.append(
            f"[{T3_TAG}] Image is overexposed / washed out "
            f"(mean brightness {mean_bright:.1f} > threshold {bright_max:.1f})"
        )

    attack_votes = len(rules_fired)
    is_attack = attack_votes >= votes_required
    scenario = _classify_scenario(
        presentation_votes=presentation_votes,
        lighting_votes=lighting_votes,
        total_votes=attack_votes,
        votes_required=votes_required,
    )

    liveness_score = max(0.0, min(1.0, 1.0 - (attack_votes * 0.25)))

    metrics = {
        "blur_variance": round(blur_var, 2),
        "hf_ratio": round(hf_ratio, 4),
        "glare_ratio": round(glare_ratio, 5),
        "mean_brightness": round(mean_bright, 2),
        "attack_votes": float(attack_votes),
        "liveness_score": round(liveness_score, 3),
    }

    if is_attack:
        outcome = (
            "PRESENTATION_ATTACK_DETECTED"
            if scenario == T4_TAG
            else "LIGHTING_VARIATION_DETECTED"
        )
        severity = "high" if scenario == T4_TAG else "medium"
        decision = Decision.create(
            stage="liveness",
            status="flagged",
            outcome=outcome,
            score=liveness_score,
            threshold=1.0 - (votes_required * 0.25),
            severity=severity,
            confidence=round(min(1.0, attack_votes / votes_required), 2),
            rules_fired=rules_fired,
            reasons=reasons,
            config_hash=config_hash,
            input_ref=input_ref,
            latency_ms=timer.ms(),
            model="liveness-heuristic-v1",
            model_version="1.0",
        )
    else:
        passed_reasons = (
            reasons
            if reasons
            else [
                f"[{NORMAL_TAG}] All liveness cues passed "
                f"(sharpness={blur_var:.1f}, glare={glare_ratio:.4f}, "
                f"brightness={mean_bright:.1f})"
            ]
        )
        decision = Decision.create(
            stage="liveness",
            status="completed",
            outcome="GENUINE_LIVE_SAMPLE",
            score=liveness_score,
            threshold=1.0 - (votes_required * 0.25),
            severity="info",
            confidence=0.95,
            rules_fired=rules_fired,
            reasons=passed_reasons,
            config_hash=config_hash,
            input_ref=input_ref,
            latency_ms=timer.ms(),
            model="liveness-heuristic-v1",
            model_version="1.0",
        )

    return decision, metrics
