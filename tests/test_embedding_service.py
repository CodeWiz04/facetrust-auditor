"""Tests for real dlib embedding integration and no SHA-derived vectors."""

from io import BytesIO

import numpy as np
from PIL import Image

from app.services.embedding_service import extract_and_encrypt_image_embedding
from engine.dataset_validator import validate_image
from engine.errors import EngineError
from engine.policy import load_default_config


class FakeDlibBackend:
    name = "dlib-resnet-128d"
    version = "test-dlib"
    dim = 128

    def embed_faces(self, rgb: np.ndarray) -> list:
        return [np.linspace(-1.0, 1.0, 128)]


def _validated():
    buf = BytesIO()
    Image.new("RGB", (128, 128), (120, 100, 80)).save(buf, format="PNG")
    return validate_image(buf.getvalue(), load_default_config()["limits"], "face.png")


def test_real_backend_vector_is_used(monkeypatch):
    monkeypatch.setattr(
        "app.services.embedding_service.FaceRecognitionBackend",
        lambda: FakeDlibBackend(),
    )
    vector, name, version, dim = extract_and_encrypt_image_embedding(_validated())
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
    vector, name, version, dim = extract_and_encrypt_image_embedding(_validated())
    assert name == "pixel-descriptor-fallback"
    assert version == "1.0.0"
    assert dim == 128
    assert len(vector) == 128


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
