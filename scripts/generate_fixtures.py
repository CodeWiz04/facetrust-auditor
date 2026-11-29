#!/usr/bin/env python3
"""Generate sanitized synthetic FR-5 fixtures (T3 lighting, T4 replay).

No real faces, consent records, EXIF/GPS metadata or private data are used.
Generated image files are ignored by Git; the committed manifest documents
their expected names, hashes and semantics.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import sys
from pathlib import Path

import numpy as np
from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.fixtures_liveness import FIXTURE_SPECS, fixture_image, png_bytes  # noqa: E402

MANIFEST_COLUMNS = [
    "fixture_id",
    "filename",
    "relative_path",
    "test_case",
    "scenario",
    "expected_status",
    "expected_rule",
    "width",
    "height",
    "format",
    "sha256",
    "privacy_class",
    "notes",
]


def _write_fixture(root: Path, spec, *, force: bool) -> dict[str, str]:
    target_dir = root / spec.directory
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / spec.filename

    if target.exists() and not force:
        raise FileExistsError(f"{target} already exists; pass --force to overwrite")

    image: np.ndarray = fixture_image(spec.fixture_id)
    target.write_bytes(png_bytes(image))

    with Image.open(target) as check:
        width, height = check.size
        image_format = (check.format or "PNG").lower()

    return {
        "fixture_id": spec.fixture_id,
        "filename": spec.filename,
        "relative_path": target.relative_to(root).as_posix(),
        "test_case": spec.test_case,
        "scenario": spec.scenario,
        "expected_status": spec.expected_status,
        "expected_rule": spec.expected_rule,
        "width": str(width),
        "height": str(height),
        "format": image_format,
        "sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
        "privacy_class": "synthetic-non-biometric",
        "notes": spec.notes,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=ROOT,
        help="project root containing engine/ and tests/ (default: parent of scripts/)",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="overwrite existing generated fixtures",
    )
    args = parser.parse_args()

    root = args.repo_root.resolve()
    rows = [_write_fixture(root, spec, force=args.force) for spec in FIXTURE_SPECS]

    generated_manifest = root / "fixtures" / "generated" / "manifest_generated.csv"
    generated_manifest.parent.mkdir(parents=True, exist_ok=True)
    with generated_manifest.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=MANIFEST_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)

    print(f"Generated {len(rows)} fixtures under {root / 'fixtures'}")
    print(f"Manifest: {generated_manifest}")
    for row in rows:
        print(f"  {row['fixture_id']:<12} {row['relative_path']} sha256={row['sha256'][:12]}...")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
