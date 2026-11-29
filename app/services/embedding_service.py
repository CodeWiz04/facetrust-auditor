"""Face embedding extraction service for real dlib-resnet-128d vectors."""

from __future__ import annotations

import uuid
from io import BytesIO

import numpy as np
from PIL import Image
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.crypto import encrypt_embedding
from app.core.errors import AppError
from app.models.dataset import BiometricEmbedding, SubjectImage
from app.services import policy_service
from engine.dataset_validator import ValidatedImage, validate_image
from engine.embeddings import extract_embedding
from engine.errors import EngineError
from engine.face_backends import FaceRecognitionBackend
from engine.hashing import config_hash


def _pixel_descriptor(validated: ValidatedImage) -> list[float]:
    """Dependency-free 128-d descriptor labeled separately from biometric models."""
    with Image.open(BytesIO(validated.png_bytes)) as image:
        gray = np.asarray(image.convert("L").resize((16, 8)), dtype=np.float64)
    return (gray.reshape(-1) / 127.5 - 1.0).tolist()


def extract_and_encrypt_image_embedding(
    validated: ValidatedImage,
) -> tuple[list[float], str, str, int]:
    """Prefer dlib-resnet-128d; otherwise return an explicit pixel fallback."""
    try:
        backend = FaceRecognitionBackend()
        config = {"config_hash": "standalone"}
        cfg_hash = "0" * 64
        decision, vector = extract_embedding(validated, backend, cfg_hash)
        if vector is not None:
            return vector.tolist(), backend.name, backend.version, backend.dim
    except EngineError:
        pass

    return _pixel_descriptor(validated), "pixel-descriptor-fallback", "1.0.0", 128


def embed_subject_image(
    db: Session,
    subject_id: str,
    image_id: str,
) -> dict:
    """Extract and persist dlib embedding metadata for a stored subject image."""
    image = db.get(SubjectImage, image_id)
    if image is None or image.subject_id != subject_id:
        raise AppError("NOT-FOUND", detail="Subject image not found")

    from app.services.dataset_service import get_decrypted_image

    decrypted = get_decrypted_image(image)
    config = policy_service.get_active_config(db)
    validated = validate_image(
        decrypted,
        limits=config["limits"],
        claimed_name=image.original_filename,
    )

    backend = FaceRecognitionBackend()
    decision, vector = extract_embedding(validated, backend, config_hash(config))
    if vector is None:
        code = decision.rules_fired[0] if decision.rules_fired else "EMB-NO-FACE"
        raise EngineError(code, decision.reasons[0] if decision.reasons else "No face detected")

    row = db.scalar(
        select(BiometricEmbedding).where(BiometricEmbedding.image_id == image_id)
    )
    if row:
        row.encrypted_embedding = encrypt_embedding(vector.tolist())
        row.model_name = backend.name
        row.model_version = backend.version
        row.vector_dim = backend.dim
    else:
        row = BiometricEmbedding(
            id=str(uuid.uuid4()),
            image_id=image_id,
            subject_id=subject_id,
            model_name=backend.name,
            model_version=backend.version,
            encrypted_embedding=encrypt_embedding(vector.tolist()),
            vector_dim=backend.dim,
        )
        db.add(row)
    db.commit()
    db.refresh(row)
    return {
        "id": row.id,
        "image_id": row.image_id,
        "subject_id": row.subject_id,
        "model_name": row.model_name,
        "model_version": row.model_version,
        "vector_dim": row.vector_dim,
        "created_at": row.created_at,
    }
