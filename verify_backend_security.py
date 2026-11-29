"""Requirement verifier for the backend security handoff (P0-2/3/5/6, P1-5, P2-3).

Copy this file to the repository root, then run:

    python verify_backend_security.py
    python verify_backend_security.py --with-tests

The script performs static checks first. With ``--with-tests`` it also runs the
targeted pytest modules. Exit code 0 means every checked requirement passed.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent

REQUIRED_FILES = [
    "app/core/config.py",
    "app/services/deletion_service.py",
    "tests/test_dataset_api.py",
    "tests/test_dataset_service.py",
    "tests/test_final_adversarial.py",
    "tests/test_deletion_api.py",
    "tests/test_backend_hardening.py",
    "docs/ARCHITECTURE_AND_THREAT_MODEL.md",
    ".env.example",
    "requirements.txt",
]

TEST_TARGETS = [
    "tests/test_dataset_api.py",
    "tests/test_dataset_service.py",
    "tests/test_final_adversarial.py",
    "tests/test_deletion_api.py",
    "tests/test_backend_hardening.py",
]

results: list[tuple[bool, str, str]] = []


def record(ok: bool, label: str, detail: str = "") -> None:
    results.append((bool(ok), label, detail))


def text(path: str) -> str:
    file_path = ROOT / path
    if not file_path.is_file():
        return ""
    return file_path.read_text(encoding="utf-8", errors="replace")


def git_executable() -> str:
    """Prefer real Git on Windows; the system32 stub silently does nothing."""
    if os.name == "nt":
        candidate = Path(r"C:\Program Files\Git\cmd\git.exe")
        if candidate.exists():
            return str(candidate)
    return "git"


def python_executable() -> str:
    """Use the project venv when available, since it has the test dependencies."""
    if os.name == "nt":
        candidate = ROOT / ".venv" / "Scripts" / "python.exe"
    else:
        candidate = ROOT / ".venv" / "bin" / "python"
    return str(candidate) if candidate.is_file() else sys.executable


def git_tracked(rel_path: str) -> bool | None:
    """True = tracked, False = untracked, None = Git unavailable."""
    try:
        proc = subprocess.run(
            [git_executable(), "ls-files", "--error-unmatch", "--", rel_path],
            cwd=ROOT,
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


def static_checks() -> None:
    # --- Files present ---------------------------------------------------
    missing = [p for p in REQUIRED_FILES if not (ROOT / p).is_file()]
    record(not missing, "All backend security files placed at required paths", ", ".join(missing))

    api = text("tests/test_dataset_api.py")
    svc = text("tests/test_dataset_service.py")
    adv = text("tests/test_final_adversarial.py")
    dele = text("tests/test_deletion_api.py")
    hard = text("tests/test_backend_hardening.py")
    dsvc = text("app/services/deletion_service.py")
    cfg = text("app/core/config.py")
    env = text(".env.example")
    req = text("requirements.txt")
    doc = text("docs/ARCHITECTURE_AND_THREAT_MODEL.md")
    gitignore = text(".gitignore")

    # --- P0-2: dataset auth/CSRF tests ----------------------------------
    record(
        all(
            token in api
            for token in ("csrf_headers", "AUTH-SESSION-INVALID", "ACCESS_DENIED", "actor_id")
        ),
        "P0-2 test_dataset_api.py: login/CSRF/401/403/ACCESS_DENIED/actor_id",
    )
    record(
        "actor_id" in svc and "test_dataset_audit_entries_always_record_non_null_actor_id" in svc,
        "P0-2 test_dataset_service.py: non-null actor_id audit test",
    )
    record(
        all(token in adv for token in ("csrf_headers", "ACCESS_DENIED", "actor_id", "AUTH-SESSION-INVALID")),
        "P0-2 test_final_adversarial.py: real auth/CSRF + denied audit",
    )

    # --- P0-3: mandatory request data and confirmation ------------------
    record(
        "request_data: SubjectDeletionRequest," in dsvc
        and "request_data: SubjectDeletionRequest | None" not in dsvc
        and re.search(r"\bconfirm\s*=\s*True\s*,", dsvc) is None,
        "P0-3 execute_privacy_deletion requires request_data (no default)",
    )
    record(
        "confirm=request_data.confirm" in dsvc
        and "CFG-CONFIRMATION-REQUIRED" in dsvc,
        "P0-3 service uses request_data.confirm and raises CFG-CONFIRMATION-REQUIRED",
    )
    record(
        "test_service_requires_request_data_argument" in dele
        and "test_service_rejects_unconfirmed_request_with_stable_code" in dele
        and "model_construct" in dele,
        "P0-3 deletion tests cover mandatory request_data and confirm guard",
    )

    # --- P0-5: secret exposure -------------------------------------------
    key_line = re.search(r"^BIOMETRIC_ENCRYPTION_KEY=(.*)$", env, re.M)
    record(
        key_line is not None and key_line.group(1).strip() == "",
        "P0-5 .env.example has empty BIOMETRIC_ENCRYPTION_KEY",
        (key_line.group(0) if key_line else "line missing"),
    )
    record(
        "PUBLISHED_EXAMPLE_KEYS" in cfg
        and "validate_for_runtime" in cfg
        and cfg.find("PUBLISHED_EXAMPLE_KEYS", cfg.find("def validate_for_runtime")) > -1,
        "P0-5 config.validate_for_runtime() rejects PUBLISHED_EXAMPLE_KEYS",
    )
    record(
        "test_published_example_biometric_key_rejected_in_production" in hard,
        "P0-5 backend hardening test for published key",
    )
    tracked = git_tracked("endpoint-check-v2.csv")
    record(
        tracked is False,
        "P0-5 endpoint-check-v2.csv is NOT tracked by Git",
        "tracked" if tracked else ("untracked" if tracked is False else "Git unavailable"),
    )
    record(
        "endpoint-check-v2.csv" in gitignore,
        "P0-5 endpoint-check-v2.csv is ignored by .gitignore",
    )

    # --- P0-6: pinned cryptography --------------------------------------
    pin = re.search(r"^cryptography==\d+\.\d+\.\d+\s*$", req, re.M)
    record(pin is not None, "P0-6 cryptography is pinned", pin.group(0) if pin else "not pinned")

    # --- P1-5: real restart recovery ------------------------------------
    record(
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
        "P1-5 real file-based SQLite restart test with lifespan + dispose_engine + /audit/verify",
    )

    # --- P2-3: architecture and threat model ----------------------------
    mermaid_blocks = len(re.findall(r"```mermaid", doc))
    threats = len(re.findall(r"^\|\s*T-\d+\s*\|", doc, re.M))
    record(mermaid_blocks >= 2, "P2-3 document contains >= 2 Mermaid diagrams", str(mermaid_blocks))
    record(threats >= 8, "P2-3 document maps >= 8 threats", str(threats))
    record(
        all(token in doc for token in ("Trust boundaries", "Data model", "Decision schema", "Audit entry schema", "actor_id")),
        "P2-3 document covers trust boundaries, data model, decision & audit schemas",
    )


def pytest_checks() -> None:
    command = [python_executable(), "-m", "pytest", "-q", *TEST_TARGETS]
    print("\nRunning: " + " ".join(command))
    try:
        proc = subprocess.run(command, cwd=ROOT)
    except OSError as exc:
        record(False, "Targeted pytest run", str(exc))
        return
    record(proc.returncode == 0, "Targeted pytest run", f"exit code {proc.returncode}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--with-tests",
        action="store_true",
        help="also run the targeted pytest modules",
    )
    args = parser.parse_args()

    print(f"Verifying backend security handoff in: {ROOT}\n")
    static_checks()
    if args.with_tests:
        pytest_checks()

    failures = 0
    for ok, label, detail in results:
        status = "PASS" if ok else "FAIL"
        suffix = f"  ({detail})" if detail else ""
        print(f"[{status}] {label}{suffix}")
        if not ok:
            failures += 1

    print(f"\nRESULT: {len(results) - failures}/{len(results)} checks passed, {failures} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
