"""Safe synthetic image fixtures for FR-5 T3/T4 scenarios.

These are generated from pixels only. They contain no real faces, no EXIF/GPS
metadata, and no personal data. They are safe to commit and safe to share.
"""

from __future__ import annotations

from dataclasses import dataclass
from io import BytesIO
from typing import Any

import numpy as np
from PIL import Image, ImageDraw, ImageEnhance, ImageFilter

from engine.policy import update_config

DEFAULT_SIZE = (180, 180)


@dataclass(frozen=True)
class FixtureSpec:
    """Static description used by the fixture generator and manifest."""

    fixture_id: str
    filename: str
    directory: str
    test_case: str
    scenario: str
    expected_status: str
    expected_rule: str
    notes: str


FIXTURE_SPECS: tuple[FixtureSpec, ...] = (
    FixtureSpec(
        "LIVE-NORMAL", "live_normal.png", "fixtures/generated", "T3 control",
        "normal lighting", "completed", "-",
        "sharp face-like synthetic image with normal luminance",
    ),
    FixtureSpec(
        "T3-DIM", "t3_dim.png", "fixtures/generated", "T3",
        "dim lighting variation", "flagged", "LIV-TOO-DARK",
        "sharp but underexposed; fires lighting rule without blur",
    ),
    FixtureSpec(
        "T3-HARSH", "t3_harsh.png", "fixtures/generated", "T3",
        "harsh/overexposed lighting", "flagged", "LIV-TOO-BRIGHT",
        "sharp but overexposed; no saturated glare patch",
    ),
    FixtureSpec(
        "T4-PRINT", "t4_printed.png", "fixtures/degraded", "T4",
        "printed-image simulation", "flagged", "LIV-BLURRY",
        "softened low-contrast print-like replay",
    ),
    FixtureSpec(
        "T4-SCREEN", "t4_screen_replay.png", "fixtures/degraded", "T4",
        "screen-replay simulation", "flagged", "LIV-SCREEN-MOIRE",
        "display grid/moire pattern with glossy glare patch",
    ),
)


def _array(img: Image.Image) -> np.ndarray:
    return np.asarray(img.convert("RGB"), dtype=np.uint8)


def _add_noise(arr: np.ndarray, *, seed: int, amplitude: int) -> np.ndarray:
    rng = np.random.default_rng(seed)
    noise = rng.integers(-amplitude, amplitude + 1, arr.shape, dtype=np.int16)
    return np.clip(arr.astype(np.int16) + noise, 0, 255).astype(np.uint8)


def live_normal_image(size: tuple[int, int] = DEFAULT_SIZE) -> np.ndarray:
    """Sharp, well-lit synthetic face-like image used as the positive control."""
    img = Image.new("RGB", size, color=(140, 150, 160))
    draw = ImageDraw.Draw(img)
    w, h = size
    draw.ellipse([int(0.28 * w), int(0.25 * h), int(0.40 * w), int(0.39 * h)], fill=(35, 35, 35))
    draw.ellipse([int(0.60 * w), int(0.25 * h), int(0.72 * w), int(0.39 * h)], fill=(35, 35, 35))
    draw.rectangle(
        [int(0.47 * w), int(0.43 * h), int(0.53 * w), int(0.62 * h)],
        fill=(70, 55, 55),
    )
    draw.line(
        [int(0.35 * w), int(0.75 * h), int(0.65 * w), int(0.75 * h)],
        fill=(45, 35, 35),
        width=4,
    )
    draw.arc(
        [int(0.34 * w), int(0.58 * h), int(0.66 * w), int(0.80 * h)],
        start=0,
        end=180,
        fill=(205, 100, 100),
        width=3,
    )
    return _add_noise(_array(img), seed=11, amplitude=6)


def dim_lighting_image(size: tuple[int, int] = DEFAULT_SIZE) -> np.ndarray:
    """Sharp but underexposed image for T3 lighting variation."""
    img = Image.new("RGB", size, color=(46, 46, 46))
    draw = ImageDraw.Draw(img)
    w, h = size
    draw.ellipse([int(0.28 * w), int(0.25 * h), int(0.40 * w), int(0.39 * h)], fill=(12, 12, 12))
    draw.ellipse([int(0.60 * w), int(0.25 * h), int(0.72 * w), int(0.39 * h)], fill=(12, 12, 12))
    draw.rectangle(
        [int(0.47 * w), int(0.43 * h), int(0.53 * w), int(0.62 * h)],
        fill=(24, 18, 18),
    )
    draw.line(
        [int(0.35 * w), int(0.75 * h), int(0.65 * w), int(0.75 * h)],
        fill=(10, 8, 8),
        width=4,
    )
    return _add_noise(_array(img), seed=12, amplitude=8)


def harsh_lighting_image(size: tuple[int, int] = DEFAULT_SIZE) -> np.ndarray:
    """Sharp but overexposed image for T3 harsh lighting."""
    img = Image.new("RGB", size, color=(222, 222, 222))
    draw = ImageDraw.Draw(img)
    w, h = size
    draw.ellipse([int(0.28 * w), int(0.25 * h), int(0.40 * w), int(0.39 * h)], fill=(188, 188, 188))
    draw.ellipse([int(0.60 * w), int(0.25 * h), int(0.72 * w), int(0.39 * h)], fill=(188, 188, 188))
    draw.rectangle(
        [int(0.47 * w), int(0.43 * h), int(0.53 * w), int(0.62 * h)],
        fill=(202, 196, 196),
    )
    draw.line(
        [int(0.35 * w), int(0.75 * h), int(0.65 * w), int(0.75 * h)],
        fill=(185, 180, 180),
        width=4,
    )
    return _add_noise(_array(img), seed=13, amplitude=8)


def printed_image(size: tuple[int, int] = DEFAULT_SIZE) -> np.ndarray:
    """Soft, dark, low-contrast print-like replay for T4."""
    img = Image.fromarray(live_normal_image(size))
    blurred = img.filter(ImageFilter.GaussianBlur(radius=9))
    dimmed = ImageEnhance.Brightness(blurred).enhance(0.34)
    return _array(dimmed)


def screen_replay_image(size: tuple[int, int] = DEFAULT_SIZE) -> np.ndarray:
    """Display-grid/moire pattern with a glossy glare patch for T4."""
    w, h = size
    img = Image.new("RGB", (w, h), color=(118, 128, 138))
    pixels = img.load()
    for y in range(h):
        for x in range(w):
            if (x // 4 + y // 4) % 2 == 0:
                pixels[x, y] = (74, 84, 94)
            elif y % 8 < 2:
                pixels[x, y] = (168, 178, 188)
    draw = ImageDraw.Draw(img)
    draw.rectangle([int(0.62 * w), int(0.16 * h), int(0.84 * w), int(0.34 * h)], fill=(255, 255, 255))
    return _add_noise(_array(img), seed=14, amplitude=5)


def png_bytes(image: np.ndarray) -> bytes:
    """Encode a NumPy RGB image as deterministic PNG bytes."""
    buf = BytesIO()
    Image.fromarray(image).save(buf, format="PNG", optimize=False)
    return buf.getvalue()


def tuned_config(base_config: dict, changes: dict[str, Any]) -> dict:
    """Return a validated policy copy with dotted liveness threshold changes."""
    updated, _ = update_config(base_config, changes)
    return updated


def fixture_image(fixture_id: str, size: tuple[int, int] = DEFAULT_SIZE) -> np.ndarray:
    """Build one named fixture image."""
    builders = {
        "LIVE-NORMAL": live_normal_image,
        "T3-DIM": dim_lighting_image,
        "T3-HARSH": harsh_lighting_image,
        "T4-PRINT": printed_image,
        "T4-SCREEN": screen_replay_image,
    }
    if fixture_id not in builders:
        raise KeyError(f"unknown fixture_id: {fixture_id}")
    return builders[fixture_id](size)
