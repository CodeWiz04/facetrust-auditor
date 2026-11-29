"""FR-1 dataset API tests with real admin login, CSRF enforcement, and audit attribution.

All mutating calls now use an authenticated administrator session and the
``X-CSRF-Token`` header. Negative tests assert 401/403 plus the ACCESS_DENIED
audit event with a non-null ``actor_id``.
"""

from __future__ import annotations

import io
import json
from datetime import date

import pytest
from fastapi.testclient import TestClient
from PIL import Image
from sqlalchemy import select

from app.core.config import get_settings
from app.db.session import SessionLocal
from app.models.audit import AuditLog
from app.models.user import User
from tests.conftest import ApiHelper

ADMIN_EMAIL = "dataset-admin@example.com"
AUDITOR_EMAIL = "dataset-auditor@example.com"


@pytest.fixture(scope="module")
def valid_png_bytes() -> bytes:
    img = Image.new("RGB", (120, 120), color=(50, 100, 150))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


@pytest.fixture
def api(tmp_path, monkeypatch, client: TestClient) -> ApiHelper:
    """Full app with a real admin login and an isolated storage directory."""
    storage_root = tmp_path / "storage"
    storage_root.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(get_settings(), "storage_dir", str(storage_root))

    helper = ApiHelper(client)
    helper.register_and_login(ADMIN_EMAIL)
    return helper


def _subject_payload(code: str, **overrides: object) -> dict:
    payload = {
        "subject_code": code,
        "consent_given": True,
        "consent_date": str(date.today()),
        "purpose": "evaluation",
        "group": "male_20s_medium",
    }
    payload.update(overrides)
    return payload


def _audit_rows(event: str) -> list[AuditLog]:
    with SessionLocal() as db:
        return list(
            db.scalars(
                select(AuditLog).where(AuditLog.event == event).order_by(AuditLog.seq)
            ).all()
        )


# --------------------------------------------------------------------------- Happy path
def test_api_create_and_get_subject(api: ApiHelper):
    resp = api.client.post(
        "/api/v1/dataset/subjects",
        json=_subject_payload("sub_api_01"),
        headers=api.csrf_headers(),
    )
    assert resp.status_code == 201, resp.text
    data = resp.json()
    assert data["subject_code"] == "sub_api_01"
    assert data["consent_status"] == "granted"
    assert data["group"] == "male_20s_medium"
    assert data["image_count"] == 0

    subject_id = data["id"]
    get_resp = api.client.get(f"/api/v1/dataset/subjects/{subject_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["id"] == subject_id


def test_api_create_duplicate_rejected(api: ApiHelper):
    payload = _subject_payload("sub_api_dup", group="female_30s")
    resp1 = api.client.post(
        "/api/v1/dataset/subjects", json=payload, headers=api.csrf_headers()
    )
    assert resp1.status_code == 201, resp1.text

    resp2 = api.client.post(
        "/api/v1/dataset/subjects", json=payload, headers=api.csrf_headers()
    )
    assert resp2.status_code == 400
    assert resp2.json()["error_code"] == "CON-INVALID"


def test_api_create_subject_validation_error(api: ApiHelper):
    # Future consent date must fail Pydantic validation
    payload = _subject_payload("sub_future", consent_date="2099-01-01", group=None)
    payload.pop("group")
    resp = api.client.post(
        "/api/v1/dataset/subjects", json=payload, headers=api.csrf_headers()
    )
    assert resp.status_code == 422
    assert resp.json()["error_code"] == "VALIDATION-FAILED"


def test_api_image_upload_and_listing(api: ApiHelper, valid_png_bytes: bytes):
    subj_resp = api.client.post(
        "/api/v1/dataset/subjects",
        json=_subject_payload("sub_img_01", purpose="threshold_tuning", group="group_x"),
        headers=api.csrf_headers(),
    )
    assert subj_resp.status_code == 201, subj_resp.text
    subject_id = subj_resp.json()["id"]

    upload_resp = api.client.post(
        f"/api/v1/dataset/subjects/{subject_id}/images",
        files={"file": ("face1.png", valid_png_bytes, "image/png")},
        headers=api.csrf_headers(),
    )
    assert upload_resp.status_code == 201, upload_resp.text
    img_data = upload_resp.json()
    assert img_data["subject_id"] == subject_id
    assert img_data["width"] == 120
    assert img_data["height"] == 120
    assert img_data["detected_type"] == "png"
    assert img_data["clean_hash"].startswith("sha256:")

    list_resp = api.client.get(f"/api/v1/dataset/subjects/{subject_id}/images")
    assert list_resp.status_code == 200
    images_list = list_resp.json()
    assert images_list["total"] == 1
    assert images_list["items"][0]["id"] == img_data["id"]


def test_api_upload_corrupted_file_rejected(api: ApiHelper):
    subj_resp = api.client.post(
        "/api/v1/dataset/subjects",
        json=_subject_payload("sub_bad_upload"),
        headers=api.csrf_headers(),
    )
    assert subj_resp.status_code == 201, subj_resp.text
    subject_id = subj_resp.json()["id"]

    upload_resp = api.client.post(
        f"/api/v1/dataset/subjects/{subject_id}/images",
        files={"file": ("malicious.png", b"Not a real PNG file at all!", "image/png")},
        headers=api.csrf_headers(),
    )
    assert upload_resp.status_code == 400
    assert upload_resp.json()["error_code"] == "FILE-TYPE-INVALID"


def test_api_withdraw_consent_blocks_future_uploads(
    api: ApiHelper, valid_png_bytes: bytes
):
    subj_resp = api.client.post(
        "/api/v1/dataset/subjects",
        json=_subject_payload("sub_revoker", purpose="bias_audit"),
        headers=api.csrf_headers(),
    )
    assert subj_resp.status_code == 201, subj_resp.text
    subject_id = subj_resp.json()["id"]

    withdraw_resp = api.client.post(
        f"/api/v1/dataset/subjects/{subject_id}/withdraw-consent",
        json={"reason": "User revoked authorization"},
        headers=api.csrf_headers(),
    )
    assert withdraw_resp.status_code == 200
    assert withdraw_resp.json()["consent_status"] == "withdrawn"

    upload_resp = api.client.post(
        f"/api/v1/dataset/subjects/{subject_id}/images",
        files={"file": ("face.png", valid_png_bytes, "image/png")},
        headers=api.csrf_headers(),
    )
    assert upload_resp.status_code == 400
    assert upload_resp.json()["error_code"] == "CON-WITHDRAWN"


# --------------------------------------------------------------------------- Auth / CSRF (P0-2)
def test_dataset_requests_require_authentication(client: TestClient):
    """Anonymous reads and writes must both fail with 401 AUTH-SESSION-INVALID."""
    anon_write = client.post(
        "/api/v1/dataset/subjects", json=_subject_payload("sub_anonymous")
    )
    assert anon_write.status_code == 401
    assert anon_write.json()["error_code"] == "AUTH-SESSION-INVALID"

    for path in (
        "/api/v1/dataset/subjects",
        "/api/v1/dataset/subjects/does-not-exist",
        "/api/v1/dataset/subjects/does-not-exist/images",
    ):
        anon_read = client.get(path)
        assert anon_read.status_code == 401
        assert anon_read.json()["error_code"] == "AUTH-SESSION-INVALID"


def test_dataset_mutation_requires_csrf(api: ApiHelper):
    """Valid session without X-CSRF-Token must be rejected with 403."""
    resp = api.client.post(
        "/api/v1/dataset/subjects", json=_subject_payload("sub_no_csrf")
    )
    assert resp.status_code == 403
    assert resp.json()["error_code"] == "AUTH-CSRF-INVALID"


def test_auditor_cannot_create_subject_and_denial_is_audited(
    api: ApiHelper, client: TestClient
):
    """Auditor role gets 403, an ACCESS_DENIED audit row with real actor_id.

    Analysts are intentionally allowed to mutate dataset records; auditors are
    read-only. The role is changed explicitly through the admin API so the
    denial path is exercised under a server-enforced role.
    """
    created = api.register(AUDITOR_EMAIL)
    assert created.status_code == 201, created.text
    changed = api.client.patch(
        f"/api/v1/users/{created.json()['id']}/role",
        json={"role": "auditor"},
        headers=api.csrf_headers(),
    )
    assert changed.status_code == 200, changed.text

    with TestClient(client.app) as auditor_client:
        auditor = ApiHelper(auditor_client)
        assert auditor.login(AUDITOR_EMAIL).status_code == 200

        denied = auditor_client.post(
            "/api/v1/dataset/subjects",
            json=_subject_payload("sub_auditor_denied"),
            headers=auditor.csrf_headers(),
        )
        assert denied.status_code == 403
        assert denied.json()["error_code"] == "AUTH-FORBIDDEN"

        # Read access is allowed for auditors; only the mutation is denied.
        assert auditor_client.get("/api/v1/dataset/subjects").status_code == 200

    with SessionLocal() as db:
        auditor_user = db.scalar(select(User).where(User.email == AUDITOR_EMAIL))
        assert auditor_user is not None

    denials = []
    for row in _audit_rows("ACCESS_DENIED"):
        if json.loads(row.payload_json).get("action") == "dataset.create":
            denials.append(row)
    assert denials, "ACCESS_DENIED for dataset.create must be recorded"
    assert denials[-1].actor_id == auditor_user.id
    assert denials[-1].actor_id is not None
    assert denials[-1].actor_role == "auditor"


def test_successful_dataset_mutation_audit_has_non_null_actor_id(api: ApiHelper):
    resp = api.client.post(
        "/api/v1/dataset/subjects",
        json=_subject_payload("sub_actor_audit"),
        headers=api.csrf_headers(),
    )
    assert resp.status_code == 201, resp.text

    with SessionLocal() as db:
        admin_user = db.scalar(select(User).where(User.email == ADMIN_EMAIL))
        assert admin_user is not None

    registrations = _audit_rows("SUBJECT_REGISTERED")
    assert registrations
    assert registrations[-1].actor_id == admin_user.id
    assert registrations[-1].actor_id is not None
    assert registrations[-1].actor_role == "admin"
