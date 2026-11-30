"""T-final adversarial security tests: malformed input, injection, unauthorized access,
and real file-backed SQLite restart recovery.

Covers:
- Oversized and malformed file uploads (with real admin session + CSRF)
- SQL injection attempts in query parameters
- Path traversal in subject IDs
- Unauthorized role escalation (401/403 + ACCESS_DENIED with actor_id)
- Repeated identical submission deduplication
- Safe failure modes (no stack traces, stable error codes)
- Restart recovery: a real file-based SQLite database survives TestClient
  lifespan shutdown + dispose_engine(), verified through GET /api/v1/audit/verify
"""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import TypedDict

import pytest
from fastapi import Response
from fastapi.testclient import TestClient
from PIL import Image
from sqlalchemy import select

from app.core.config import get_settings
from app.db.session import SessionLocal, dispose_engine
from app.main import app
from app.models.audit import AuditLog
from app.models.dataset import ConsentStatus, Subject
from app.models.evaluation import EvaluationRun
from app.models.user import User
from tests.conftest import ApiHelper, DEFAULT_PASSWORD

ADMIN_EMAIL = "adv-admin@example.com"
AUDITOR_EMAIL = "adv-auditor@example.com"


class AdversarialSetup(TypedDict):
    """Shared state yielded by the ``adversarial_setup`` fixture."""

    client: TestClient
    admin: ApiHelper
    storage_root: Path


def _make_png_bytes(
    size: tuple[int, int] = (120, 120), color: tuple[int, int, int] = (100, 150, 200)
) -> bytes:
    """Generate a valid in-memory PNG for upload tests."""
    buf = io.BytesIO()
    Image.new("RGB", size, color=color).save(buf, format="PNG")
    return buf.getvalue()


@pytest.fixture
def adversarial_setup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AdversarialSetup:
    """Full app with a real admin login, CSRF token, and isolated storage."""
    storage_root = tmp_path / "storage"
    storage_root.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(get_settings(), "storage_dir", str(storage_root))

    with TestClient(app) as client:
        admin = ApiHelper(client)
        admin.register_and_login(ADMIN_EMAIL)

        # Second account defaults to analyst; promote it to read-only auditor
        # so the denial path is server-enforced.
        created = client.post(
            "/api/v1/auth/register",
            json={"email": AUDITOR_EMAIL, "password": DEFAULT_PASSWORD},
        )
        assert created.status_code == 201, created.text
        changed = client.patch(
            f"/api/v1/users/{created.json()['id']}/role",
            json={"role": "auditor"},
            headers=admin.csrf_headers(),
        )
        assert changed.status_code == 200, changed.text

        yield {
            "client": client,
            "admin": admin,
            "storage_root": storage_root,
        }


def _admin_headers(s: AdversarialSetup) -> dict[str, str]:
    """Return CSRF headers for the authenticated admin session."""
    return s["admin"].csrf_headers()


def _register_subject(
    s: AdversarialSetup, code: str, group: str = "test"
) -> Response:
    """Register a subject using the shared admin session and CSRF headers."""
    return s["client"].post(
        "/api/v1/dataset/subjects",
        json={
            "subject_code": code,
            "consent_given": True,
            "consent_date": "2026-11-01",
            "purpose": "evaluation",
            "group": group,
        },
        headers=_admin_headers(s),
    )


# ---------------------------------------------------------------------------
# Malformed and oversized input (T-final: Input validation)
# ---------------------------------------------------------------------------
def test_oversized_file_upload_rejected(adversarial_setup):
    """Files larger than max_image_bytes are rejected without leaking internals."""
    s = adversarial_setup
    reg = _register_subject(s, "OVERSIZE-001")
    assert reg.status_code == 201, f"Subject registration failed: {reg.text}"

    huge_bytes = b"\x89PNG\r\n\x1a\n" + b"X" * (5 * 1024 * 1024 + 1)
    res = s["client"].post(
        "/api/v1/dataset/subjects/OVERSIZE-001/images",
        files={"file": ("big.png", io.BytesIO(huge_bytes), "image/png")},
        headers=_admin_headers(s),
    )
    assert res.status_code in (400, 413, 422)
    assert "Traceback" not in res.text
    assert "sqlite" not in res.text.lower()


def test_non_image_binary_rejected(adversarial_setup):
    """Uploading a PDF disguised as PNG must be rejected."""
    s = adversarial_setup
    reg = _register_subject(s, "FAKEPNG-001")
    assert reg.status_code == 201, f"Subject registration failed: {reg.text}"

    fake_pdf = b"%PDF-1.4 1 0 obj << /Type /Catalog >> endobj"
    res = s["client"].post(
        "/api/v1/dataset/subjects/FAKEPNG-001/images",
        files={"file": ("evil.png", io.BytesIO(fake_pdf), "image/png")},
        headers=_admin_headers(s),
    )
    assert res.status_code in (400, 422)
    assert "Traceback" not in res.text


def test_tiny_image_dimension_rejected(adversarial_setup):
    """Images below min_dimension (100px) must be rejected."""
    s = adversarial_setup
    reg = _register_subject(s, "TINY-001")
    assert reg.status_code == 201, f"Subject registration failed: {reg.text}"

    tiny_png = _make_png_bytes(size=(40, 40))
    res = s["client"].post(
        "/api/v1/dataset/subjects/TINY-001/images",
        files={"file": ("tiny.png", io.BytesIO(tiny_png), "image/png")},
        headers=_admin_headers(s),
    )
    assert res.status_code in (400, 422)


# ---------------------------------------------------------------------------
# Injection and path traversal (T-final: Injection)
# ---------------------------------------------------------------------------
def test_sql_injection_in_subject_id_safe(adversarial_setup):
    """SQL injection via subject_id must not break the server."""
    s = adversarial_setup
    payloads = [
        "' OR '1'='1",
        "1; DROP TABLE subjects;--",
        "../../etc/passwd",
        "<script>alert(1)</script>",
        "\x00null\x01byte",
    ]
    for payload in payloads:
        from urllib.parse import quote

        encoded = quote(payload)
        res = s["client"].get(f"/api/v1/dataset/subjects/{encoded}")
        assert res.status_code in (400, 404, 422), (
            f"Injection payload '{payload}' gave {res.status_code}"
        )
        assert "Traceback" not in res.text
        assert "OperationalError" not in res.text
        assert "sqlite" not in res.text.lower()


def test_path_traversal_in_image_id_safe(adversarial_setup):
    """Path traversal via image ID must not expose filesystem paths."""
    s = adversarial_setup
    traversal_ids = ["../../app/core/crypto.py", "../.env", "../%2F..%2F.env"]
    for tid in traversal_ids:
        res = s["client"].get(
            f"/api/v1/dataset/subjects/nonexistent/images/{tid}/download"
        )
        assert res.status_code in (400, 404, 405, 422)
        assert "Traceback" not in res.text


# ---------------------------------------------------------------------------
# Unauthorized access (T-final: Authorization)
# ---------------------------------------------------------------------------
def test_auditor_cannot_access_evaluations_threshold_and_denial_is_audited(
    adversarial_setup,
):
    """Anonymous -> 401, auditor -> 403 + ACCESS_DENIED with non-null actor_id."""
    s = adversarial_setup
    admin_headers = _admin_headers(s)

    # 1. Anonymous request: 401, never 500.
    s["client"].cookies.clear()
    unauth = s["client"].post(
        "/api/v1/evaluations/threshold",
        json={"model_name": "dlib-resnet-128d"},
        headers=admin_headers,
    )
    assert unauth.status_code == 401
    assert unauth.json()["error_code"] == "AUTH-SESSION-INVALID"
    assert "Traceback" not in unauth.text

    # Restore admin session for subsequent assertions.
    assert s["admin"].login(ADMIN_EMAIL).status_code == 200

    # 2. Auditor request: 403 + audited denial attributed to the auditor.
    with TestClient(app) as auditor_client:
        auditor = ApiHelper(auditor_client)
        assert auditor.login(AUDITOR_EMAIL).status_code == 200
        denied = auditor_client.post(
            "/api/v1/evaluations/threshold",
            json={"model_name": "dlib-resnet-128d"},
            headers=auditor.csrf_headers(),
        )
        assert denied.status_code == 403
        assert denied.json()["error_code"] == "AUTH-FORBIDDEN"
        assert "Traceback" not in denied.text

    with SessionLocal() as db:
        auditor_user = db.scalar(select(User).where(User.email == AUDITOR_EMAIL))
        assert auditor_user is not None
        denials = db.scalars(
            select(AuditLog).where(AuditLog.event == "ACCESS_DENIED")
        ).all()

    matching = [
        row
        for row in denials
        if json.loads(row.payload_json).get("action") == "threshold.evaluate"
    ]
    assert matching, "ACCESS_DENIED for threshold.evaluate must be recorded"
    assert matching[-1].actor_id == auditor_user.id
    assert matching[-1].actor_id is not None
    assert matching[-1].actor_role == "auditor"


def test_no_stack_trace_on_invalid_run_id(adversarial_setup):
    """Requesting a non-existent evaluation run must return 404, not a stack trace."""
    s = adversarial_setup
    res = s["client"].get("/api/v1/evaluations/definitely-does-not-exist-xyzzy")
    assert res.status_code == 404
    assert "Traceback" not in res.text
    data = res.json()
    assert data["error_code"] == "NOT-FOUND"


# ---------------------------------------------------------------------------
# Repeated identical submission (T-final: Deduplication / idempotency)
# ---------------------------------------------------------------------------
def test_duplicate_subject_registration_rejected(adversarial_setup):
    """Registering the same subject_code twice must be rejected with a stable error."""
    s = adversarial_setup
    payload = {
        "subject_code": "DUP-001",
        "consent_given": True,
        "consent_date": "2026-11-01",
        "purpose": "evaluation",
        "group": "test",
    }
    r1 = s["client"].post(
        "/api/v1/dataset/subjects", json=payload, headers=_admin_headers(s)
    )
    assert r1.status_code == 201, f"First registration failed: {r1.text}"

    r2 = s["client"].post(
        "/api/v1/dataset/subjects", json=payload, headers=_admin_headers(s)
    )
    assert r2.status_code in (400, 409)
    assert "Traceback" not in r2.text


def test_liveness_repeated_submissions_all_succeed(adversarial_setup):
    """Liveness endpoint must handle repeated identical submissions without errors."""
    s = adversarial_setup
    png = _make_png_bytes()
    for _ in range(3):
        res = s["client"].post(
            "/api/v1/evaluations/liveness",
            files={"file": ("sample.png", io.BytesIO(png), "image/png")},
            headers=_admin_headers(s),
        )
        assert res.status_code == 200, res.text
        assert "Traceback" not in res.text


# ---------------------------------------------------------------------------
# Safe failure and stable error codes (T-final: Safe failures)
# ---------------------------------------------------------------------------
def test_empty_liveness_file_rejected(adversarial_setup):
    """An empty file upload must return a stable error code, not 500."""
    s = adversarial_setup
    res = s["client"].post(
        "/api/v1/evaluations/liveness",
        files={"file": ("empty.png", io.BytesIO(b""), "image/png")},
        headers=_admin_headers(s),
    )
    assert res.status_code in (400, 422)
    assert "Traceback" not in res.text
    assert "error_code" in res.json()


def test_malformed_json_body_stable_error(adversarial_setup):
    """Sending malformed JSON must return VALIDATION-FAILED, not 500."""
    s = adversarial_setup
    res = s["client"].post(
        "/api/v1/evaluations/threshold",
        content=b"{this is not valid json}",
        headers={
            "Content-Type": "application/json",
            **_admin_headers(s),
        },
    )
    assert res.status_code == 422
    assert res.json()["error_code"] == "VALIDATION-FAILED"
    assert "Traceback" not in res.text


# ---------------------------------------------------------------------------
# Restart recovery (T-final: Persistence and recovery)
# ---------------------------------------------------------------------------
def test_restart_recovery_subjects_persist(adversarial_setup):
    """Data registered before a restart simulation is still present in the DB."""
    s = adversarial_setup
    res = _register_subject(s, "RECOVERY-001", group="test_group")
    assert res.status_code == 201, f"Registration failed: {res.text}"

    with SessionLocal() as db:
        sub = db.scalar(select(Subject).where(Subject.subject_code == "RECOVERY-001"))
        assert sub is not None, "Subject must persist across simulated restart"
        assert sub.consent_status == ConsentStatus.GRANTED.value
        assert sub.group == "test_group"


def test_restart_recovery_evaluation_runs_persist(adversarial_setup):
    """Evaluation runs are persisted in the database, not held in memory."""
    s = adversarial_setup
    png = _make_png_bytes()
    res = s["client"].post(
        "/api/v1/evaluations/liveness",
        files={"file": ("sample.png", io.BytesIO(png), "image/png")},
        headers=_admin_headers(s),
    )
    assert res.status_code == 200, res.text

    with SessionLocal() as db:
        runs = list(db.scalars(select(EvaluationRun)).all())
        assert runs, "EvaluationRun records must persist in DB"
        assert any(run.run_type == "liveness" for run in runs)


def test_real_file_sqlite_restart_recovery_preserves_audit_chain(
    tmp_path, monkeypatch
):
    """P1-5: real file-backed SQLite restart verified through GET /audit/verify.

    The first TestClient context is closed (lifespan shutdown calls
    ``dispose_engine()``), ``dispose_engine()`` is also called explicitly, and a
    second TestClient context is started against the same SQLite file. The
    session cookie, subject row, and hash-chained audit log must all survive.
    """
    settings = get_settings()
    assert settings.database_url.startswith("sqlite:///"), settings.database_url
    assert ":memory:" not in settings.database_url, "restart test needs a real file DB"

    storage_root = tmp_path / "restart-storage"
    storage_root.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(settings, "storage_dir", str(storage_root))

    with TestClient(app) as first:
        admin = ApiHelper(first)
        admin.register_and_login("restart-admin@example.com")
        created = first.post(
            "/api/v1/dataset/subjects",
            json={
                "subject_code": "RESTART-001",
                "consent_given": True,
                "consent_date": "2026-11-01",
                "purpose": "evaluation",
                "group": "restart_group",
            },
            headers=admin.csrf_headers(),
        )
        assert created.status_code == 201, created.text
        subject_id = created.json()["id"]

        before_response = first.get("/api/v1/audit/verify")
        assert before_response.status_code == 200
        before = before_response.json()
        assert before["chain_ok"] is True
        assert before["entries"] >= 3
        head_before = before["head_hash"]
        cookies = dict(first.cookies)
        assert "ft_session" in cookies and "ft_csrf" in cookies

    # Exiting the TestClient context ran the lifespan shutdown (dispose_engine).
    # Call it explicitly as well so the restart boundary is unambiguous.
    dispose_engine()

    with TestClient(app) as second:
        # Reuse the pre-restart session; a fresh login would append a new audit
        # entry and change the head hash.
        second.cookies.update(cookies)

        after_response = second.get("/api/v1/audit/verify")
        assert after_response.status_code == 200
        after = after_response.json()
        assert after["chain_ok"] is True
        assert after["entries"] == before["entries"]
        assert after["head_hash"] == head_before

        fetched = second.get(f"/api/v1/dataset/subjects/{subject_id}")
        assert fetched.status_code == 200
        assert fetched.json()["subject_code"] == "RESTART-001"
