"""Tests for scripts/verify_fixtures.py (synthetic images only, no real faces)."""

from __future__ import annotations

from datetime import date
from io import BytesIO
from pathlib import Path

import numpy as np
from PIL import Image

from scripts.verify_fixtures import main, verify

TODAY = date(2026, 11, 30)
MANIFEST_HEADER = "subject_id,consent_given,consent_date,purpose,image_file,group\n"


def _jpeg(exif: bool = False) -> bytes:
    """A synthetic noise JPEG (not a face), optionally with EXIF incl. GPS."""
    rng = np.random.default_rng(0)
    img = Image.fromarray(rng.integers(0, 255, (160, 160, 3), dtype=np.uint8), "RGB")
    out = BytesIO()
    if exif:
        meta = Image.Exif()
        meta[0x010F] = "ExampleCam"  # Make
        meta[0x8825] = {1: "N", 2: (1.0, 2.0, 3.0)}  # GPS IFD
        img.save(out, format="JPEG", exif=meta.tobytes())
    else:
        img.save(out, format="JPEG")
    return out.getvalue()


def _subject(root: Path, code: str = "sub_001", name: str = "normal_1.jpg",
             data: bytes | None = None) -> Path:
    folder = root / code
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_bytes(data if data is not None else _jpeg())
    return path


def _manifest(root: Path, *codes: str) -> None:
    rows = "".join(f"{c},true,2026-11-01,evaluation,{c},undisclosed\n" for c in codes)
    (root / "manifest.csv").write_text(MANIFEST_HEADER + rows)


def test_empty_folder_passes(tmp_path, capsys):
    (tmp_path / ".gitkeep").touch()
    (tmp_path / "README.md").write_text("docs")
    assert verify(tmp_path, today=TODAY).ok
    assert main(["--dir", str(tmp_path)]) == 0
    assert "PASS" in capsys.readouterr().out


def test_valid_subject_passes(tmp_path):
    _subject(tmp_path)
    _manifest(tmp_path, "sub_001")
    report = verify(tmp_path, today=TODAY)
    assert report.ok, report.violations
    assert (report.subjects, report.images) == (1, 1)


def test_bad_file_name_fails(tmp_path, capsys):
    _subject(tmp_path, name="smiling_1.jpg")
    _manifest(tmp_path, "sub_001")
    report = verify(tmp_path, today=TODAY)
    assert not report.ok
    assert any("sub_001/smiling_1.jpg" in v for v in report.violations)
    assert main(["--dir", str(tmp_path)]) == 1
    assert "FAIL" in capsys.readouterr().out


def test_bad_folder_name_fails(tmp_path):
    _subject(tmp_path, code="alice")
    report = verify(tmp_path, today=TODAY)
    assert any(v.startswith("alice/") for v in report.violations)


def test_image_with_exif_fails(tmp_path):
    _subject(tmp_path, data=_jpeg(exif=True))
    _manifest(tmp_path, "sub_001")
    report = verify(tmp_path, today=TODAY)
    assert not report.ok
    assert any("EXIF" in v for v in report.violations)


def test_invalid_image_fails(tmp_path):
    _subject(tmp_path, data=b"not an image")
    _manifest(tmp_path, "sub_001")
    report = verify(tmp_path, today=TODAY)
    assert any("FILE-TYPE-INVALID" in v for v in report.violations)


def test_subject_missing_from_manifest_fails(tmp_path):
    _subject(tmp_path, code="sub_001")
    _subject(tmp_path, code="sub_002")
    _manifest(tmp_path, "sub_001")
    report = verify(tmp_path, today=TODAY)
    assert not report.ok
    assert any(v.startswith("sub_002/") and "manifest" in v for v in report.violations)


def test_missing_manifest_fails(tmp_path):
    _subject(tmp_path)
    report = verify(tmp_path, today=TODAY)
    assert any("manifest not found" in v for v in report.violations)


def test_consent_not_given_fails(tmp_path):
    _subject(tmp_path)
    (tmp_path / "manifest.csv").write_text(
        MANIFEST_HEADER + "sub_001,false,2026-11-01,evaluation,sub_001,undisclosed\n"
    )
    report = verify(tmp_path, today=TODAY)
    assert any("CON-NOT-GRANTED" in v for v in report.violations)
    assert any(v.startswith("sub_001/") for v in report.violations)


def test_too_many_subjects_fails(tmp_path):
    codes = [f"sub_{i:03d}" for i in range(1, 7)]
    for code in codes:
        _subject(tmp_path, code=code)
    _manifest(tmp_path, *codes)
    report = verify(tmp_path, today=TODAY)
    assert any("at most 5" in v for v in report.violations)
