"""Tests for real dlib embedding integration and no SHA-derived vectors."""

import json
from datetime import date
from io import BytesIO

import numpy as np
import pytest
from PIL import Image
from sqlalchemy import select

from app.services.embedding_service import extract_and_encrypt_image_embedding
from engine.dataset_validator import validate_image
from engine.errors import EngineError
from engine.policy import load_default_config

CFG_HASH = "a" * 64


@pytest.fixture(autouse=True)
def _select_dlib_backend(monkeypatch):
    """These tests exercise backend selection through fakes patched over
    FaceRecognitionBackend, so they opt back into the default 'dlib' choice that
    tests/conftest.py overrides with the synthetic 'pixel' backend."""
    monkeypatch.setenv("FACE_EMBEDDING_BACKEND", "dlib")


class FakeDlibBackend:
    name = "dlib-resnet-128d"
    version = "test-dlib"
    dim = 128

    def embed_faces(self, rgb: np.ndarray) -> list:
        return [np.linspace(-1.0, 1.0, 128)]


class FakeNoFaceBackend(FakeDlibBackend):
    def embed_faces(self, rgb: np.ndarray) -> list:
        return []


class FakeMultiFaceBackend(FakeDlibBackend):
    def embed_faces(self, rgb: np.ndarray) -> list:
        return [np.linspace(-1.0, 1.0, 128), np.linspace(1.0, -1.0, 128)]


def _backend_unavailable():
    raise EngineError("EMB-BACKEND-UNAVAILABLE", "dlib unavailable")


def _validated():
    buf = BytesIO()
    Image.new("RGB", (128, 128), (120, 100, 80)).save(buf, format="PNG")
    return validate_image(buf.getvalue(), load_default_config()["limits"], "face.png")


def test_real_backend_vector_is_used(monkeypatch):
    monkeypatch.setattr(
        "app.services.embedding_service.FaceRecognitionBackend",
        lambda: FakeDlibBackend(),
    )
    vector, name, version, dim = extract_and_encrypt_image_embedding(_validated(), CFG_HASH)
    assert name == "dlib-resnet-128d"
    assert version == "test-dlib"
    assert dim == 128
    assert len(vector) == 128


def test_missing_backend_uses_explicit_pixel_descriptor(monkeypatch):
    def unavailable():
        raise EngineError("EMB-BACKEND-UNAVAILABLE", "dlib unavailable")

    monkeypatch.setattr(
        "app.services.embedding_service.FaceRecognitionBackend",
        unavailable,
    )
    vector, name, version, dim = extract_and_encrypt_image_embedding(_validated(), CFG_HASH)
    assert name == "pixel-descriptor-fallback"
    assert version == "1.0.0"
    assert dim == 128
    assert len(vector) == 128


def test_deepface_backend_selected_by_environment(monkeypatch):
    class FakeDeepFaceBackend(FakeDlibBackend):
        name = "deepface-facenet-128d"
        version = "test-deepface"

    monkeypatch.setenv("FACE_EMBEDDING_BACKEND", "deepface")
    monkeypatch.setattr(
        "app.services.embedding_service.DeepFaceBackend",
        lambda: FakeDeepFaceBackend(),
    )
    vector, name, version, dim = extract_and_encrypt_image_embedding(_validated(), CFG_HASH)
    assert name == "deepface-facenet-128d"
    assert version == "test-deepface"
    assert dim == 128
    assert len(vector) == 128


def test_unknown_backend_configuration_fails_loudly(monkeypatch):
    monkeypatch.setenv("FACE_EMBEDDING_BACKEND", "unknown-model")
    with pytest.raises(EngineError) as exc:
        extract_and_encrypt_image_embedding(_validated(), CFG_HASH)
    assert exc.value.code == "EMB-BACKEND-ERROR"


def test_embedding_endpoint_requires_authentication(client):
    response = client.post(
        "/api/v1/dataset/subjects/subject-id/images/image-id/embed"
    )
    assert response.status_code == 401


def test_embedding_endpoint_requires_csrf(api):
    api.register_and_login("embedding-admin@example.com")
    response = api.client.post(
        "/api/v1/dataset/subjects/subject-id/images/image-id/embed"
    )
    assert response.status_code == 403


# --------------------------------------------------------------- FR-2: no fallback when dlib is present
@pytest.mark.parametrize(
    ("backend_cls", "code"),
    [(FakeNoFaceBackend, "EMB-NO-FACE"), (FakeMultiFaceBackend, "EMB-MULTI-FACE")],
)
def test_available_backend_without_vector_rejects_instead_of_fallback(
    monkeypatch, backend_cls, code
):
    monkeypatch.setattr(
        "app.services.embedding_service.FaceRecognitionBackend", lambda: backend_cls()
    )
    with pytest.raises(EngineError) as exc:
        extract_and_encrypt_image_embedding(_validated(), CFG_HASH)
    assert exc.value.code == code


def test_backend_runtime_error_is_not_masked_by_fallback(monkeypatch):
    def broken():
        raise EngineError("EMB-BACKEND-ERROR", "bad detector")

    monkeypatch.setattr("app.services.embedding_service.FaceRecognitionBackend", broken)
    with pytest.raises(EngineError) as exc:
        extract_and_encrypt_image_embedding(_validated(), CFG_HASH)
    assert exc.value.code == "EMB-BACKEND-ERROR"


def test_active_policy_config_hash_is_passed_to_engine(monkeypatch):
    seen = {}
    real = __import__("engine.embeddings", fromlist=["extract_embedding"]).extract_embedding

    def spy(validated, backend, cfg_hash):
        seen["cfg_hash"] = cfg_hash
        return real(validated, backend, cfg_hash)

    monkeypatch.setattr(
        "app.services.embedding_service.FaceRecognitionBackend", lambda: FakeDlibBackend()
    )
    monkeypatch.setattr("app.services.embedding_service.extract_embedding", spy)
    extract_and_encrypt_image_embedding(_validated(), CFG_HASH)
    assert seen["cfg_hash"] == CFG_HASH


# --------------------------------------------------------------- API-level: upload + /embed
EMBED_ADMIN = "embed-admin@example.com"


@pytest.fixture
def admin_api(tmp_path, monkeypatch, api):
    from app.core.config import get_settings

    storage = tmp_path / "storage"
    storage.mkdir()
    monkeypatch.setattr(get_settings(), "storage_dir", str(storage))
    api.register_and_login(EMBED_ADMIN)
    return api


def _png() -> bytes:
    buf = BytesIO()
    Image.new("RGB", (120, 120), (50, 100, 150)).save(buf, format="PNG")
    return buf.getvalue()


def _create_subject(api, code: str) -> str:
    resp = api.client.post(
        "/api/v1/dataset/subjects",
        json={
            "subject_code": code,
            "consent_given": True,
            "consent_date": str(date.today()),
            "purpose": "evaluation",
            "group": "group_a",
        },
        headers=api.csrf_headers(),
    )
    assert resp.status_code == 201, resp.text
    return resp.json()["id"]


def _upload(api, subject_id: str):
    return api.client.post(
        f"/api/v1/dataset/subjects/{subject_id}/images",
        files={"file": ("face.png", _png(), "image/png")},
        headers=api.csrf_headers(),
    )


def _embed(api, subject_id: str, image_id: str):
    return api.client.post(
        f"/api/v1/dataset/subjects/{subject_id}/images/{image_id}/embed",
        headers=api.csrf_headers(),
    )


def _audit(event: str):
    from app.db.session import SessionLocal
    from app.models.audit import AuditLog

    with SessionLocal() as db:
        return list(
            db.scalars(select(AuditLog).where(AuditLog.event == event).order_by(AuditLog.seq))
        )


def _admin_id() -> str:
    from app.db.session import SessionLocal
    from app.models.user import User

    with SessionLocal() as db:
        return db.scalar(select(User.id).where(User.email == EMBED_ADMIN))


def _assert_no_vector(payload: dict) -> None:
    for value in payload.values():
        assert not isinstance(value, (list, tuple, dict)), payload
    assert "embedding" not in payload and "vector" not in payload


def test_no_face_upload_rejected_when_backend_available(admin_api, monkeypatch):
    from app.db.session import SessionLocal
    from app.models.dataset import BiometricEmbedding, SubjectImage

    monkeypatch.setattr(
        "app.services.embedding_service.FaceRecognitionBackend", lambda: FakeNoFaceBackend()
    )
    subject_id = _create_subject(admin_api, "sub_noface")
    resp = _upload(admin_api, subject_id)

    assert resp.status_code == 400, resp.text
    assert resp.json()["error_code"] == "EMB-NO-FACE"
    with SessionLocal() as db:
        assert db.scalars(select(SubjectImage)).all() == []
        assert db.scalars(select(BiometricEmbedding)).all() == []
    from app.core.config import get_settings
    import pathlib

    assert list((pathlib.Path(get_settings().storage_dir) / "images").glob("*.enc")) == []


def test_withdrawn_subject_cannot_be_embedded(admin_api, monkeypatch):
    from app.db.session import SessionLocal
    from app.models.dataset import BiometricEmbedding

    monkeypatch.setattr(
        "app.services.embedding_service.FaceRecognitionBackend", _backend_unavailable
    )
    subject_id = _create_subject(admin_api, "sub_withdrawn_embed")
    up = _upload(admin_api, subject_id)
    assert up.status_code == 201, up.text
    image_id = up.json()["id"]

    wd = admin_api.client.post(
        f"/api/v1/dataset/subjects/{subject_id}/withdraw-consent",
        json={"reason": "subject request"},
        headers=admin_api.csrf_headers(),
    )
    assert wd.status_code == 200, wd.text

    # Even with a working backend, consent must gate extraction.
    monkeypatch.setattr(
        "app.services.embedding_service.FaceRecognitionBackend", lambda: FakeDlibBackend()
    )
    resp = _embed(admin_api, subject_id, image_id)
    assert resp.status_code == 400, resp.text
    assert resp.json()["error_code"] == "CON-WITHDRAWN"

    with SessionLocal() as db:
        rows = db.scalars(select(BiometricEmbedding)).all()
        assert [r.model_name for r in rows] == ["pixel-descriptor-fallback"]

    rejected = _audit("EMBEDDING_REJECTED")
    assert len(rejected) == 1
    entry = rejected[0]
    assert entry.actor_id == _admin_id()
    assert entry.actor_role == "admin"
    assert entry.ip
    payload = json.loads(entry.payload_json)
    assert payload["error_code"] == "CON-WITHDRAWN"
    assert payload["image_id"] == image_id
    _assert_no_vector(payload)
    assert _audit("EMBEDDING_CREATED") == []


def test_embed_endpoint_writes_created_and_rejected_audit_events(admin_api, monkeypatch):
    monkeypatch.setattr(
        "app.services.embedding_service.FaceRecognitionBackend", _backend_unavailable
    )
    subject_id = _create_subject(admin_api, "sub_embed_audit")
    up = _upload(admin_api, subject_id)
    assert up.status_code == 201, up.text
    image_id = up.json()["id"]

    monkeypatch.setattr(
        "app.services.embedding_service.FaceRecognitionBackend", lambda: FakeDlibBackend()
    )
    ok = _embed(admin_api, subject_id, image_id)
    assert ok.status_code == 200, ok.text
    assert ok.json()["model_name"] == "dlib-resnet-128d"

    created = _audit("EMBEDDING_CREATED")
    assert len(created) == 1
    c = created[0]
    assert c.actor_id == _admin_id()
    assert c.actor_role == "admin"
    assert c.ip
    payload = json.loads(c.payload_json)
    assert payload["image_id"] == image_id
    assert payload["model_name"] == "dlib-resnet-128d"
    assert payload["vector_dim"] == 128
    assert len(payload["config_hash"]) == 64
    _assert_no_vector(payload)

    monkeypatch.setattr(
        "app.services.embedding_service.FaceRecognitionBackend", lambda: FakeNoFaceBackend()
    )
    bad = _embed(admin_api, subject_id, image_id)
    assert bad.status_code == 400, bad.text
    assert bad.json()["error_code"] == "EMB-NO-FACE"

    rejected = _audit("EMBEDDING_REJECTED")
    assert len(rejected) == 1
    r = rejected[0]
    assert r.actor_id == _admin_id()
    assert r.actor_role == "admin"
    assert r.ip
    rp = json.loads(r.payload_json)
    assert rp["error_code"] == "EMB-NO-FACE"
    _assert_no_vector(rp)


def test_extract_with_explicit_synthetic_backend_returns_vector_preview(admin_api, monkeypatch):
    """FACE_EMBEDDING_BACKEND=pixel: Extract works and shows the synthetic vector."""
    monkeypatch.setenv("FACE_EMBEDDING_BACKEND", "pixel")
    subject_id = _create_subject(admin_api, "sub_embed_synthetic")
    up = _upload(admin_api, subject_id)
    assert up.status_code == 201, up.text

    resp = _embed(admin_api, subject_id, up.json()["id"])
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["model_name"] == "pixel-descriptor-fallback"
    assert body["vector_dim"] == 128
    assert len(body["vector_preview"]) == 128
    assert all(-1.0 <= v <= 1.0 for v in body["vector_preview"])
    assert body["vector_l2_norm"] > 0

    # Audit entries must still never contain the vector.
    for entry in _audit("EMBEDDING_CREATED"):
        _assert_no_vector(json.loads(entry.payload_json))


def test_extract_without_backend_and_without_explicit_opt_in_fails_closed(admin_api, monkeypatch):
    """dlib missing and no explicit synthetic selection: refuse, never substitute."""
    monkeypatch.setenv("FACE_EMBEDDING_BACKEND", "dlib")
    monkeypatch.setattr(
        "app.services.embedding_service.FaceRecognitionBackend", _backend_unavailable
    )
    subject_id = _create_subject(admin_api, "sub_embed_failclosed")
    up = _upload(admin_api, subject_id)
    assert up.status_code == 201, up.text

    resp = _embed(admin_api, subject_id, up.json()["id"])
    assert resp.status_code >= 400
    assert resp.json()["error_code"] == "EMB-BACKEND-UNAVAILABLE"
    assert "vector_preview" not in resp.json()


def test_real_backend_vector_is_never_returned_to_the_client(admin_api, monkeypatch):
    """A real face model's vector must not appear in the API response."""
    monkeypatch.setattr(
        "app.services.embedding_service.FaceRecognitionBackend", _backend_unavailable
    )
    subject_id = _create_subject(admin_api, "sub_embed_real_hidden")
    up = _upload(admin_api, subject_id)
    assert up.status_code == 201, up.text

    monkeypatch.setattr(
        "app.services.embedding_service.FaceRecognitionBackend", lambda: FakeDlibBackend()
    )
    resp = _embed(admin_api, subject_id, up.json()["id"])
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["model_name"] == "dlib-resnet-128d"
    assert body["vector_preview"] is None
    assert body["vector_l2_norm"] is None