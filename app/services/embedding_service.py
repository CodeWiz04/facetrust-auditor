"""Face embedding extraction service for real dlib-resnet-128d vectors."""

from __future__ import annotations

import os
import uuid
from io import BytesIO

import numpy as np
from PIL import Image
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import audit
from app.core.crypto import encrypt_embedding
from app.core.errors import AppError
from app.models.dataset import BiometricEmbedding, ConsentStatus, SubjectImage
from app.services import policy_service
from engine.dataset_validator import ValidatedImage, validate_image
from engine.embeddings import extract_embedding
from engine.errors import EngineError
from engine.face_backends import DeepFaceBackend, FaceRecognitionBackend


SYNTHETIC_MODEL = "pixel-descriptor-fallback"


def _synthetic_backend_selected() -> bool:
    """True only when FACE_EMBEDDING_BACKEND=pixel was set explicitly by the operator."""
    return os.getenv("FACE_EMBEDDING_BACKEND", "").strip().lower() in {"pixel", "pixel-descriptor"}


def _pixel_descriptor(validated: ValidatedImage) -> list[float]:
    """Dependency-free 128-d descriptor labeled separately from biometric models."""
    with Image.open(BytesIO(validated.png_bytes)) as image:
        gray = np.asarray(image.convert("L").resize((16, 8)), dtype=np.float64)
    return (gray.reshape(-1) / 127.5 - 1.0).tolist()


def _raise_rejection(decision) -> None:
    """Turn an engine EMBEDDING_REJECTED decision into a client-facing EngineError."""
    code = decision.rules_fired[0] if decision.rules_fired else "EMB-NO-FACE"
    reason = decision.reasons[0] if decision.reasons else "No usable face was found"
    raise EngineError(code, reason)


def _build_backend():
    """Create the configured real backend, defaulting to dlib.

    ``FACE_EMBEDDING_BACKEND=deepface`` selects the optional Facenet backend.
    Availability failures are handled by the caller's existing fallback path.
    """
    selected = os.getenv("FACE_EMBEDDING_BACKEND", "dlib").strip().lower()
    if selected in {"pixel", "pixel-descriptor"}:
        # Explicit opt-in for synthetic data (tests, evaluation suite). Real face
        # detectors correctly reject synthetic pixel patterns, so synthetic runs
        # must not depend on whether dlib happens to be installed. Reported as
        # "unavailable" so the caller's labelled fallback path handles it.
        raise EngineError("EMB-BACKEND-UNAVAILABLE", "pixel-descriptor backend selected")
    if selected in {"dlib", "face_recognition"}:
        return FaceRecognitionBackend()
    if selected in {"deepface", "facenet"}:
        return DeepFaceBackend()
    raise EngineError("EMB-BACKEND-ERROR", f"unknown embedding backend '{selected}'")


def extract_and_encrypt_image_embedding(
    validated: ValidatedImage,
    cfg_hash: str,
) -> tuple[list[float], str, str, int]:
    """Extract a real 128-d vector, rejecting images without exactly one usable face.

    The pixel-descriptor fallback is used ONLY when the dlib backend cannot be
    loaded (EMB-BACKEND-UNAVAILABLE). When the backend is available, a missing
    vector (no face, multiple faces, invalid embedding) rejects the image with
    the engine's error code; backend runtime errors propagate unchanged.
    """
    try:
        backend = _build_backend()
    except EngineError as exc:
        if exc.code != "EMB-BACKEND-UNAVAILABLE":
            raise
        return _pixel_descriptor(validated), "pixel-descriptor-fallback", "1.0.0", 128

    decision, vector = extract_embedding(validated, backend, cfg_hash)
    if vector is None:
        _raise_rejection(decision)
    return vector.tolist(), backend.name, backend.version, backend.dim


def embed_subject_image(
    db: Session,
    subject_id: str,
    image_id: str,
    actor_id: str | None = None,
    actor_role: str | None = None,
    ip: str | None = None,
) -> dict:
    """Extract and persist dlib embedding metadata for a stored subject image.

    Fail-closed on consent: only subjects whose consent is GRANTED are embedded.
    Every accepted/rejected attempt writes an EMBEDDING_CREATED/EMBEDDING_REJECTED
    audit event. Audit payloads never contain vectors.
    """
    image = db.get(SubjectImage, image_id)
    if image is None or image.subject_id != subject_id:
        raise AppError("NOT-FOUND", detail="Subject image not found")

    def _audit_rejection(code: str, cfg_hash: str | None = None) -> None:
        db.rollback()
        audit.record(
            db,
            event="EMBEDDING_REJECTED",
            actor_id=actor_id,
            actor_role=actor_role,
            ip=ip,
            payload={
                "subject_id": subject_id,
                "image_id": image_id,
                "error_code": code,
                "config_hash": cfg_hash,
            },
        )

    subject = image.subject
    if subject is None or subject.consent_status != ConsentStatus.GRANTED.value:
        status = subject.consent_status if subject is not None else "missing"
        _audit_rejection("CON-WITHDRAWN")
        raise EngineError(
            "CON-WITHDRAWN",
            f"Cannot embed image: subject consent status is '{status}'",
        )

    from app.services.dataset_service import get_decrypted_image

    config, policy = policy_service.get_active_policy(db)
    cfg_hash = policy.config_hash
    try:
        decrypted = get_decrypted_image(image)
        validated = validate_image(
            decrypted,
            limits=config["limits"],
            claimed_name=image.original_filename,
        )
        try:
            backend = _build_backend()
        except EngineError as exc:
            # Fail closed: a missing real backend is NOT silently replaced, except when
            # the operator explicitly selected the synthetic backend for demos/tests.
            if exc.code != "EMB-BACKEND-UNAVAILABLE" or not _synthetic_backend_selected():
                raise
            backend = None
        if backend is None:
            vector_values = _pixel_descriptor(validated)
            model_name, model_version, vector_dim = SYNTHETIC_MODEL, "1.0.0", 128
        else:
            decision, vector = extract_embedding(validated, backend, cfg_hash)
            if vector is None:
                _raise_rejection(decision)
            vector_values = vector.tolist()
            model_name, model_version, vector_dim = backend.name, backend.version, backend.dim
    except EngineError as exc:
        _audit_rejection(exc.code, cfg_hash)
        raise

    row = db.scalar(
        select(BiometricEmbedding).where(BiometricEmbedding.image_id == image_id)
    )
    if row:
        row.encrypted_embedding = encrypt_embedding(vector_values)
        row.model_name = model_name
        row.model_version = model_version
        row.vector_dim = vector_dim
    else:
        row = BiometricEmbedding(
            id=str(uuid.uuid4()),
            image_id=image_id,
            subject_id=subject_id,
            model_name=model_name,
            model_version=model_version,
            encrypted_embedding=encrypt_embedding(vector_values),
            vector_dim=vector_dim,
        )
        db.add(row)
    db.flush()
    # Commits the embedding row and the audit entry atomically.
    audit.record(
        db,
        event="EMBEDDING_CREATED",
        actor_id=actor_id,
        actor_role=actor_role,
        ip=ip,
        payload={
            "subject_id": subject_id,
            "image_id": image_id,
            "embedding_id": row.id,
            "model_name": row.model_name,
            "model_version": row.model_version,
            "vector_dim": row.vector_dim,
            "config_hash": cfg_hash,
        },
    )
    db.refresh(row)
    result = {
        "id": row.id,
        "image_id": row.image_id,
        "subject_id": row.subject_id,
        "model_name": row.model_name,
        "model_version": row.model_version,
        "vector_dim": row.vector_dim,
        "created_at": row.created_at,
        "vector_preview": None,
        "vector_l2_norm": None,
    }
    # Only the synthetic descriptor (a pixel statistic, not a biometric template) may be
    # shown. Real face embeddings never leave the server; the audit log never has vectors.
    if row.model_name == SYNTHETIC_MODEL:
        result["vector_preview"] = [round(float(v), 6) for v in vector_values]
        result["vector_l2_norm"] = round(float(sum(v * v for v in vector_values) ** 0.5), 6)
    return result