"""Optional real face embedding backends.

``FaceRecognitionBackend`` remains the default dlib/face_recognition path.
``DeepFaceBackend`` is opt-in through ``FACE_EMBEDDING_BACKEND=deepface`` and
uses DeepFace's Facenet 128-d model. Both backends fail closed with
``EMB-BACKEND-UNAVAILABLE`` when their optional dependency is missing, which
lets the caller keep the explicit pixel-descriptor fallback.
"""

from __future__ import annotations

import importlib

import numpy as np

from .errors import EngineError


class FaceRecognitionBackend:
    """dlib ResNet 128-d embeddings via the ``face_recognition`` package."""

    name = "dlib-resnet-128d"
    dim = 128

    def __init__(self, detector: str = "hog", num_jitters: int = 1):
        if detector not in ("hog", "cnn"):
            raise EngineError("EMB-BACKEND-ERROR", "detector must be 'hog' or 'cnn'")
        try:
            import dlib
            import face_recognition
        except Exception:  # ImportError, or a broken native build
            raise EngineError(
                "EMB-BACKEND-UNAVAILABLE",
                "face_recognition/dlib could not be imported",
            )
        self._fr = face_recognition
        self._detector = detector
        self._jitters = int(num_jitters)
        fr_version = getattr(face_recognition, "__version__", "unknown")
        dlib_version = getattr(dlib, "__version__", "unknown")
        self.version = f"face_recognition {fr_version} / dlib {dlib_version} / {detector}"

    def embed_faces(self, rgb: np.ndarray) -> list:
        """Return one normalized-compatible embedding per detected face."""
        locations = self._fr.face_locations(rgb, model=self._detector)
        if not locations:
            return []
        encodings = self._fr.face_encodings(
            rgb, known_face_locations=locations, num_jitters=self._jitters
        )
        return [np.asarray(e, dtype=np.float64) for e in encodings]


class DeepFaceBackend:
    """DeepFace Facenet 128-d embeddings.

    DeepFace expects OpenCV-style BGR arrays for numpy input, so the validated
    RGB frame is converted before calling ``represent``. ``enforce_detection``
    keeps no-face images from being embedded as the whole frame.
    """

    name = "deepface-facenet-128d"
    dim = 128

    def __init__(
        self,
        model_name: str = "Facenet",
        detector_backend: str = "opencv",
        _module: object | None = None,
    ):
        if model_name != "Facenet":
            raise EngineError(
                "EMB-BACKEND-ERROR",
                "only the 128-d Facenet model is supported",
            )
        self._model_name = model_name
        self._detector_backend = detector_backend
        try:
            module = _module if _module is not None else importlib.import_module("deepface")
        except Exception:
            raise EngineError(
                "EMB-BACKEND-UNAVAILABLE",
                "deepface could not be imported",
            )
        self._df = module
        version = getattr(module, "__version__", "unknown")
        self.version = f"deepface {version} / {model_name} / {detector_backend}"

    def embed_faces(self, rgb: np.ndarray) -> list:
        """Return one embedding per detected face, or an empty list."""
        bgr = np.ascontiguousarray(rgb[:, :, ::-1])
        try:
            results = self._df.represent(
                img_path=bgr,
                model_name=self._model_name,
                detector_backend=self._detector_backend,
                enforce_detection=True,
                align=True,
            )
        except Exception as exc:
            message = str(exc).lower()
            if (
                "no face" in message
                or "no faces" in message
                or "face could not be detected" in message
            ):
                return []
            raise EngineError(
                "EMB-BACKEND-ERROR",
                f"deepface represent failed: {type(exc).__name__}",
            )

        vectors: list[np.ndarray] = []
        for item in results or []:
            raw = item.get("embedding") if isinstance(item, dict) else item
            vectors.append(np.asarray(raw, dtype=np.float64))
        return vectors
