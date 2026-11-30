#!/usr/bin/env python3
"""Verify consented sample images in fixtures/sample_images/ before committing.

Checks (any violation -> exit code 1):
  1. Layout: fixtures/sample_images/<subject_code>/<condition>_<n>.jpg
     - subject_code matches ^sub_[0-9]{3}$
     - condition is one of: normal, dim, harsh, print_attack, screen_attack
     - at most MAX_SUBJECTS subject folders
     - no stray files (only README.md, .gitkeep and manifest.csv at the root)
  2. Every image passes engine.dataset_validator.validate_image with the
     default policy limits (engine/config/defaults.json).
  3. No EXIF/GPS metadata in the committed file (PIL getexif()).
  4. Every subject folder has a row in the consent manifest that passes
     engine.consent.evaluate_manifest (consent_given=true, not withdrawn,
     valid date and purpose).

Consent manifest: fixtures/sample_images/manifest.csv by default, in the
engine.consent schema (subject_id, consent_given, consent_date, purpose,
image_file[, group, consent_withdrawn]) with one row per subject and
image_file set to the subject folder name (e.g. sub_001).

An empty folder passes. Only file names, codes and error codes are printed;
image content is never printed.
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass, field
from datetime import date
from io import BytesIO
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine.consent import evaluate_manifest  # noqa: E402
from engine.dataset_validator import validate_image  # noqa: E402
from engine.errors import EngineError  # noqa: E402
from engine.hashing import config_hash  # noqa: E402
from engine.policy import load_default_config  # noqa: E402

DEFAULT_SAMPLE_DIR = ROOT / "fixtures" / "sample_images"
MANIFEST_NAME = "manifest.csv"
ALLOWED_ROOT_FILES = frozenset({"README.md", ".gitkeep", MANIFEST_NAME})
MAX_SUBJECTS = 5

CONDITIONS = ("normal", "dim", "harsh", "print_attack", "screen_attack")
SUBJECT_RE = re.compile(r"^sub_[0-9]{3}$")
IMAGE_RE = re.compile(r"^(" + "|".join(CONDITIONS) + r")_([1-9][0-9]?)\.jpg$")


@dataclass
class Report:
    subjects: int = 0
    images: int = 0
    violations: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.violations

    def fail(self, where: str, message: str) -> None:
        self.violations.append(f"{where}: {message}")


def _has_metadata(data: bytes) -> bool:
    """True if the file carries any EXIF block (GPS lives inside EXIF)."""
    with Image.open(BytesIO(data)) as img:
        exif = img.getexif()
        return len(exif) > 0 or bool(img.info.get("exif"))


def _check_image(path: Path, rel: str, limits: dict, report: Report) -> None:
    data = path.read_bytes()
    try:
        validate_image(data, limits, claimed_name=path.name)
    except EngineError as err:
        report.fail(rel, f"validate_image rejected ({err.code})")
        return  # undecodable: metadata check would be meaningless
    try:
        if _has_metadata(data):
            report.fail(rel, "EXIF/GPS metadata present; strip it before committing")
    except Exception as exc:  # noqa: BLE001 - report, never crash
        report.fail(rel, f"could not read metadata ({type(exc).__name__})")


def _consented_subjects(
    manifest: Path, limits: dict, cfg_hash: str, report: Report, today: date | None
) -> set[str]:
    """Return subject codes whose manifest row passes the consent gate."""
    rel = manifest.name
    if not manifest.is_file():
        report.fail(rel, "consent manifest not found")
        return set()
    try:
        results = evaluate_manifest(manifest.read_bytes(), limits, cfg_hash, today)
    except EngineError as err:
        report.fail(rel, f"manifest rejected ({err.code})")
        return set()

    consented: set[str] = set()
    for row_number, decision, record in results:
        if record is None:
            rules = ",".join(decision.rules_fired) or "unknown"
            report.fail(f"{rel} row {row_number}", f"consent rejected ({rules})")
        else:
            consented.add(record.subject_id)
    return consented


def verify(
    sample_dir: Path,
    manifest: Path | None = None,
    today: date | None = None,
) -> Report:
    report = Report()
    config = load_default_config()
    limits = config["limits"]
    cfg_hash = config_hash(config)
    manifest = manifest or sample_dir / MANIFEST_NAME

    if not sample_dir.exists():
        return report  # nothing to verify

    subject_dirs: list[Path] = []
    for entry in sorted(sample_dir.iterdir()):
        if entry.is_dir():
            if SUBJECT_RE.match(entry.name):
                subject_dirs.append(entry)
            else:
                report.fail(entry.name + "/", "folder name must match ^sub_[0-9]{3}$")
        elif entry.name not in ALLOWED_ROOT_FILES:
            report.fail(entry.name, "unexpected file at sample_images root")

    report.subjects = len(subject_dirs)
    if report.subjects > MAX_SUBJECTS:
        report.fail(".", f"{report.subjects} subjects present; at most {MAX_SUBJECTS} allowed")

    for subject in subject_dirs:
        entries = sorted(subject.iterdir())
        if not entries:
            report.fail(subject.name + "/", "empty subject folder")
        for path in entries:
            rel = f"{subject.name}/{path.name}"
            if path.is_dir():
                report.fail(rel + "/", "nested folders are not allowed")
                continue
            if not IMAGE_RE.match(path.name):
                report.fail(rel, "file name must be <condition>_<n>.jpg with condition in "
                            + "|".join(CONDITIONS))
                continue
            report.images += 1
            _check_image(path, rel, limits, report)

    if subject_dirs:
        consented = _consented_subjects(manifest, limits, cfg_hash, report, today)
        for subject in subject_dirs:
            if subject.name not in consented:
                report.fail(subject.name + "/", "no valid consented row in manifest")

    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dir", type=Path, default=DEFAULT_SAMPLE_DIR,
                        help="sample image folder (default: fixtures/sample_images)")
    parser.add_argument("--manifest", type=Path, default=None,
                        help="consent manifest (default: <dir>/manifest.csv)")
    args = parser.parse_args(argv)

    report = verify(args.dir, args.manifest)
    print(f"verify_fixtures: {args.dir}")
    print(f"  subjects: {report.subjects} (max {MAX_SUBJECTS})")
    print(f"  images:   {report.images}")
    if report.ok:
        print("  result:   PASS" + (" (folder empty)" if report.subjects == 0 else ""))
        return 0
    print(f"  result:   FAIL ({len(report.violations)} violation(s))")
    for violation in report.violations:
        print(f"    - {violation}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
