#!/usr/bin/env python3
"""Strip EXIF/GPS metadata from consented sample JPEGs before committing.

Only files matching fixtures/sample_images/<sub_NNN>/<condition>_<n>.jpg are
rewritten. Each image is rebuilt from its decoded pixels, so no EXIF, GPS or
camera metadata survives. The script exits non-zero if post-sanitization
verification fails.
"""

from __future__ import annotations

import argparse
import sys
from io import BytesIO
from pathlib import Path

from PIL import Image, ImageOps

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.verify_fixtures import IMAGE_RE, SUBJECT_RE, verify  # noqa: E402


def sanitize(sample_dir: Path) -> tuple[int, int]:
    """Rewrite matching JPEGs without metadata. Return (subjects, images)."""
    changed_images = 0
    touched_subjects: set[str] = set()
    for subject in sorted(sample_dir.iterdir()):
        if not subject.is_dir() or not SUBJECT_RE.match(subject.name):
            continue
        for path in sorted(subject.iterdir()):
            if not path.is_file() or not IMAGE_RE.match(path.name):
                continue
            with Image.open(path) as original:
                upright = ImageOps.exif_transpose(original).convert("RGB")
                rebuilt = Image.frombytes("RGB", upright.size, upright.tobytes())
                buffer = BytesIO()
                rebuilt.save(buffer, format="JPEG", quality=95)
            path.write_bytes(buffer.getvalue())
            changed_images += 1
            touched_subjects.add(subject.name)
    return len(touched_subjects), changed_images


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dir",
        type=Path,
        default=ROOT / "fixtures" / "sample_images",
        help="sample image folder (default: fixtures/sample_images)",
    )
    args = parser.parse_args(argv)

    subjects, images = sanitize(args.dir)
    print(f"sanitized {images} image(s) across {subjects} subject(s)")
    report = verify(args.dir)
    if report.ok:
        print("verify_fixtures: PASS")
        return 0
    print(f"verify_fixtures: FAIL ({len(report.violations)} violation(s))")
    for violation in report.violations:
        print(f"  - {violation}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
