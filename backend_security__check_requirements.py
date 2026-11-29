"""Checklist checker for the assigned backend-security requirements.

By default this validates the role-prefixed files in this handoff package.
Pass ``--repo <path>`` to validate the same requirements after the files have
been placed in a repository (required for the Git-tracking checks).

This file name and all of its output are free of personal names.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MANIFEST = ROOT / "backend_security__manifest.json"

outcomes: list[tuple[str, str, bool | None, str]] = []


def load_manifest() -> dict[str, str]:
    """Return {package_relative_file: destination_relative_path}."""
    if not MANIFEST.is_file():
        raise SystemExit(f"Manifest not found: {MANIFEST}")
    data = json.loads(MANIFEST.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise SystemExit("Manifest must be a JSON object")
    return data


DEST_TO_SOURCE: dict[str, Path] | None = None


def source_map() -> dict[str, Path]:
    """Build the destination-to-package lookup only in source mode."""
    global DEST_TO_SOURCE
    if DEST_TO_SOURCE is None:
        DEST_TO_SOURCE = {dest: ROOT / src for src, dest in load_manifest().items()}
    return DEST_TO_SOURCE


def record(req_id: str, label: str, ok: bool | None, detail: str = "") -> None:
    outcomes.append((req_id, label, ok, detail))


def text(repo: Path | None, dest: str) -> str:
    """Read a deliverable by its destination path, from repo or package."""
    if repo is not None:
        path = repo / dest
    else:
        path = source_map().get(dest)
        if path is None:
            return ""
    if not path.is_file():
        return ""
    return path.read_text(encoding="utf-8", errors="replace")


def git_executable() -> str:
    """Prefer real Git on Windows; the system32 stub silently does nothing."""
    if os.name == "nt":
        candidate = Path(r"C:\Program Files\Git\cmd\git.exe")
        if candidate.exists():
            return str(candidate)
    return "git"


def git_tracked(repo: Path, rel_path: str) -> bool | None:
    """True=tracked, False=untracked, None=Git unavailable/not a repo."""
    try:
        proc = subprocess.run(
            [git_executable(), "ls-files", "--error-unmatch", "--", rel_path],
            cwd=repo,
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode == 0:
        return True
    if "not a git repository" in (proc.stderr or "").lower():
        return None
    return False


def run_checks(repo: Path | None) -> None:
    api = text(repo, "tests/test_dataset_api.py")
    svc = text(repo, "tests/test_dataset_service.py")
    adv = text(repo, "tests/test_final_adversarial.py")
    dele = text(repo, "tests/test_deletion_api.py")
    hard = text(repo, "tests/test_backend_hardening.py")
    dsvc = text(repo, "app/services/deletion_service.py")
    cfg = text(repo, "app/core/config.py")
    env = text(repo, ".env.example")
    req = text(repo, "requirements.txt")
    doc = text(repo, "docs/ARCHITECTURE_AND_THREAT_MODEL.md")

    # --- P0-2, steps 6-7: authenticated /dataset/* tests ------------------
    record(
        "P0-2.6",
        "Dataset API tests use real login + CSRF and cover 401/403/ACCESS_DENIED/actor_id",
        all(
            token in api
            for token in ("csrf_headers", "AUTH-SESSION-INVALID", "ACCESS_DENIED", "actor_id")
        ),
    )
    record(
        "P0-2.7",
        "Dataset service test asserts non-null actor_id in audit entries",
        "actor_id" in svc
        and "test_dataset_audit_entries_always_record_non_null_actor_id" in svc,
    )
    record(
        "P0-2.8",
        "Adversarial test uses real auth/CSRF and asserts denied-audit entries",
        all(
            token in adv
            for token in ("csrf_headers", "ACCESS_DENIED", "actor_id", "AUTH-SESSION-INVALID")
        ),
    )

    # --- P0-3, steps 2-4: confirmation guard -----------------------------
    record(
        "P0-3.2",
        "execute_privacy_deletion requires request_data (no default)",
        "request_data: SubjectDeletionRequest," in dsvc
        and "request_data: SubjectDeletionRequest | None" not in dsvc
        and re.search(r"\bconfirm\s*=\s*True\s*,", dsvc) is None,
    )
    record(
        "P0-3.3",
        "Service uses request_data.confirm and raises CFG-CONFIRMATION-REQUIRED",
        "confirm=request_data.confirm" in dsvc
        and "CFG-CONFIRMATION-REQUIRED" in dsvc,
    )
    record(
        "P0-3.4",
        "Deletion tests cover mandatory request_data and confirm guard",
        "test_service_requires_request_data_argument" in dele
        and "test_service_rejects_unconfirmed_request_with_stable_code" in dele
        and "model_construct" in dele,
    )

    # --- P0-5: secret and artifact hygiene -------------------------------
    key_line = re.search(r"^BIOMETRIC_ENCRYPTION_KEY=(.*)$", env, re.M)
    record(
        "P0-5.1",
        ".env.example ships an empty BIOMETRIC_ENCRYPTION_KEY",
        key_line is not None and key_line.group(1).strip() == "",
        key_line.group(0) if key_line else "line missing",
    )
    validate_at = cfg.find("def validate_for_runtime")
    record(
        "P0-5.2",
        "validate_for_runtime() rejects PUBLISHED_EXAMPLE_KEYS",
        "PUBLISHED_EXAMPLE_KEYS" in cfg
        and validate_at > -1
        and cfg.find("PUBLISHED_EXAMPLE_KEYS", validate_at) > -1,
    )
    record(
        "P0-5.3",
        "Hardening test covers the published-key rejection",
        "test_published_example_biometric_key_rejected_in_production" in hard,
    )
    if repo is None:
        record("P0-5.4", "endpoint-check-v2.csv is not tracked by Git", None, "use --repo")
        record("P0-5.5", ".gitignore ignores endpoint-check-v2.csv", None, "use --repo")
    else:
        tracked = git_tracked(repo, "endpoint-check-v2.csv")
        record(
            "P0-5.4",
            "endpoint-check-v2.csv is not tracked by Git",
            tracked is False,
            "tracked" if tracked else ("untracked" if tracked is False else "Git unavailable"),
        )
        gitignore = text(repo, ".gitignore")
        record(
            "P0-5.5",
            ".gitignore ignores endpoint-check-v2.csv",
            "endpoint-check-v2.csv" in gitignore,
        )

    # --- P0-6: pinned dependency -----------------------------------------
    pin = re.search(r"^cryptography==\d+\.\d+\.\d+\s*$", req, re.M)
    record(
        "P0-6.1",
        "cryptography is pinned to an exact version",
        pin is not None,
        pin.group(0) if pin else "not pinned",
    )

    # --- P1-5: real restart recovery -------------------------------------
    record(
        "P1-5.1",
        "Restart test uses a real file DB, two lifespans, dispose_engine and /audit/verify",
        all(
            token in adv
            for token in (
                "dispose_engine()",
                "/api/v1/audit/verify",
                "with TestClient(app) as first",
                "with TestClient(app) as second",
                '":memory:" not in settings.database_url',
            )
        ),
    )

    # --- P2-3: architecture and threat model -----------------------------
    mermaid_blocks = len(re.findall(r"```mermaid", doc))
    threats = len(re.findall(r"^\|\s*T-\d+\s*\|", doc, re.M))
    record("P2-3.1", "Threat doc contains at least two Mermaid diagrams", mermaid_blocks >= 2, str(mermaid_blocks))
    record("P2-3.2", "Threat doc maps at least eight threats", threats >= 8, str(threats))
    record(
        "P2-3.3",
        "Threat doc covers trust boundaries, data model, decision and audit schemas",
        all(
            token in doc
            for token in ("Trust boundaries", "Data model", "Decision schema", "Audit entry schema", "actor_id")
        ),
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo",
        type=Path,
        help="repository root to check after installation (enables Git checks)",
    )
    args = parser.parse_args()

    repo = args.repo.resolve() if args.repo else None
    if repo is not None and not repo.is_dir():
        raise SystemExit(f"Not a directory: {repo}")
    if repo is None and not MANIFEST.is_file():
        # When this script is committed at the repository root, the handoff
        # manifest is intentionally absent; check the repository directly.
        repo = ROOT

    mode = "repository" if repo else "handoff package"
    print(f"Checking assigned backend-security requirements ({mode} mode)\n")

    run_checks(repo)

    for req_id, label, ok, detail in outcomes:
        suffix = f"  ({detail})" if detail else ""
        if ok is True:
            print(f"[PASS] {req_id}: {label}{suffix}")
        elif ok is False:
            print(f"[FAIL] {req_id}: {label}{suffix}")
        else:
            print(f"[SKIP] {req_id}: {label}{suffix}")

    passed = sum(1 for _, _, ok, _ in outcomes if ok is True)
    failed = [item for item in outcomes if item[2] is False]
    skipped = sum(1 for _, _, ok, _ in outcomes if ok is None)
    applicable = passed + len(failed)

    print(
        f"\nRESULT: {passed}/{applicable} applicable requirements passed, "
        f"{len(failed)} failure(s), {skipped} skipped"
    )
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
