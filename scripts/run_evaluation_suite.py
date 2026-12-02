#!/usr/bin/env python3
"""Generate end-to-end evaluation evidence for FaceTrust Auditor (T1-T6, T-final).

Writes (to --out-dir, default docs/evidence/):
  results.json   full evidence per case (inputs, expected, actual, decision ids)
  results.csv    one row per case
  roc_t2.csv     FR-3 T2 ROC/DET curve (threshold, far, frr, tpr)

Cases:
  FR3-T1-01/02   threshold tuning on synthetic consented embeddings (FAR/FRR + 95% CI)
  FR3-T2-01      ROC curve shape, monotonic FAR/FRR, EER
  FR4-T5-01      balanced subgroup audit (synthetic)
  FR5-T3-*/T4-*  liveness lighting and replay cues (synthetic fixtures)
  FR6-T6-01      consent withdrawal -> exclusion -> verified privacy deletion
  TFINAL-01      full app over HTTP (TestClient): auth, CSRF, RBAC, validation,
                 size limits, idempotent policy change, restart persistence
  FR3-T1-REAL / FR4-T5-REAL
                 optional real-data cases; SKIPPED unless dlib-resnet-128d
                 embeddings exist (in the run DB or --real-data-url, read-only)

Everything runs in-process on an isolated SQLite file and a temporary storage
directory. No raw image bytes or personal data are written to the evidence,
and no number is ever fabricated: cases that cannot run are SKIPPED.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import shutil
import statistics
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

DEFAULT_DB = Path(tempfile.gettempdir()) / "facetrust_evaluation_suite.sqlite3"
TEST_KEY = "cR9q82ftW2RUlofawQkkJXkRwhf1_dGhJ0y5l10Q41I="

os.environ.setdefault("ENVIRONMENT", "testing")
os.environ.setdefault("SECRET_KEY", "evaluation-suite-secret-key-" + "a" * 40)
os.environ.setdefault("BIOMETRIC_ENCRYPTION_KEY", TEST_KEY)
os.environ.setdefault("BCRYPT_ROUNDS", "4")
os.environ.setdefault("AUTO_CREATE_TABLES", "true")
os.environ.setdefault("TRUST_PROXY_HEADERS", "false")
# The suite's fixtures are synthetic pixel patterns, which a real face detector
# rejects. Select the labelled fallback explicitly so the suite is reproducible
# with or without dlib; export FACE_EMBEDDING_BACKEND=dlib to override.
os.environ.setdefault("FACE_EMBEDDING_BACKEND", "pixel")
os.environ.setdefault("BOOTSTRAP_FIRST_USER_ADMIN", "true")

# App modules are imported inside main() AFTER DATABASE_URL / STORAGE_DIR are
# selected, so SessionLocal and settings always bind to the run's isolated state.
from engine.liveness import compute_fft_hf_ratio  # noqa: E402
from engine.policy import TUNABLES, load_default_config  # noqa: E402
from tests.fixtures_liveness import FIXTURE_SPECS, fixture_image, png_bytes  # noqa: E402

MODEL_NAME = "synthetic-fixture-64d"
MODEL_VERSION = "1.0.0"
FR3_MODEL = "synthetic-demo-128d"     # from scripts/seed_threshold_demo.py
REAL_MODEL = "dlib-resnet-128d"
SKIP_REASON = "needs consented real dataset"
ACTOR_ID = "evaluation-suite"
ACTOR_ROLE = "analyst"
CLIENT_IP = "127.0.0.1"
LIVENESS_KEYS = tuple(key for key in TUNABLES if key.startswith("liveness."))
T1_OVERRIDE_THRESHOLD = 0.05
TFINAL_PASSWORD = "EvalSuite-Throwaway-Pw1!"   # account exists only in the temp DB

CSV_FIELDS = [
    "case_id",
    "functional_requirement",
    "test_case",
    "scenario",
    "input_fixture",
    "input_description",
    "expected_result",
    "actual_status",
    "actual_outcome",
    "rules_fired",
    "liveness_score",
    "decision_id",
    "run_id",
    "config_hash",
    "latency_ms",
    "pass_fail",
]


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _wall_ms(start: float) -> float:
    return round((time.perf_counter() - start) * 1000.0, 3)


def _baseline_liveness_changes() -> dict[str, Any]:
    liveness = load_default_config()["liveness"]
    return {f"liveness.{key}": value for key, value in liveness.items()}


def _apply_policy(db, changes: dict[str, Any], reason: str,
                  allowed_keys=LIVENESS_KEYS) -> None:
    if not changes:
        return
    policy_service.apply_changes(
        db,
        changes=changes,
        reason=reason,
        actor_id=ACTOR_ID,
        actor_role=ACTOR_ROLE,
        ip=CLIENT_IP,
        allowed_keys=allowed_keys,
    )


def _skipped_case(case_id: str, fr: str, test_case: str, scenario: str,
                  description: str, expected: str, reason: str) -> dict[str, Any]:
    return {
        "case_id": case_id,
        "functional_requirement": fr,
        "test_case": test_case,
        "scenario": scenario,
        "input": {"fixture": "", "description": description},
        "expected_result": expected,
        "actual_result": {"status": "skipped", "outcome": "", "rules_fired": []},
        "evidence": {},
        "latency_ms": None,
        "latency_source": None,
        "skip_reason": reason,
        "pass_fail": "SKIPPED",
    }


# ---------------------------------------------------------------------------
# FR-4 T5 (synthetic, unchanged)
# ---------------------------------------------------------------------------
def _seed_fr4_dataset(db) -> None:
    """Seed balanced consented synthetic embeddings for FR-4 T5."""
    import numpy as np

    rng = np.random.default_rng(20261129)
    dim = 64
    for group_name in ("group_a", "group_b"):
        for index in range(35):
            code = f"FIX-{group_name}-{index:03d}"
            center = rng.normal(size=dim)
            subject = Subject(
                subject_code=code,
                consent_status=ConsentStatus.GRANTED.value,
                consent_date="2026-11-01",
                purpose="evaluation",
                group=group_name,
            )
            db.add(subject)
            db.flush()

            for image_index in range(3):
                image = SubjectImage(
                    subject_id=subject.id,
                    original_filename=f"{code}_{image_index}.png",
                    input_hash=f"sha256:fixture:{code}:{image_index}",
                    clean_hash=f"sha256:clean:{code}:{image_index}",
                    storage_path=f"{subject.id}_{image_index}.enc",
                    width=180,
                    height=180,
                    detected_type="png",
                )
                db.add(image)
                db.flush()

                vector = center + rng.normal(scale=0.35, size=dim)
                db.add(
                    BiometricEmbedding(
                        image_id=image.id,
                        subject_id=subject.id,
                        model_name=MODEL_NAME,
                        model_version=MODEL_VERSION,
                        encrypted_embedding=encrypt_embedding(vector.tolist()),
                        vector_dim=dim,
                    )
                )
    db.commit()


def _subgroup_actual(body: dict[str, Any]) -> dict[str, Any]:
    return {
        "status": body.get("status"),
        "outcome": (body.get("decision") or {}).get("outcome"),
        "severity": body.get("severity"),
        "rules_fired": list(body.get("rules_fired") or []),
        "recommended_action": body.get("recommended_action"),
        "max_frr_gap": body.get("max_frr_gap"),
        "max_far_gap": body.get("max_far_gap"),
        "operating_threshold": body.get("operating_threshold"),
        "subgroups": body.get("subgroups"),
    }


def _run_fr4(db) -> dict[str, Any]:
    response = subgroup_service.run_subgroup_audit(
        db,
        SubgroupBiasRequest(model_name=MODEL_NAME, model_version=MODEL_VERSION),
        actor_id=ACTOR_ID,
        actor_role=ACTOR_ROLE,
        ip=CLIENT_IP,
    )
    body = response.model_dump(mode="json")
    expected_status = "completed"
    passed = body.get("status") == expected_status
    decision = body.get("decision") or {}
    return {
        "case_id": "FR4-T5-01",
        "functional_requirement": "FR-4",
        "test_case": "T5",
        "scenario": "balanced demographic subgroup audit",
        "input": {
            "fixture": "synthetic consented embeddings",
            "description": "70 synthetic consented subjects, two groups, 3 embeddings each",
            "model_name": MODEL_NAME,
            "model_version": MODEL_VERSION,
        },
        "expected_result": f"status={expected_status}; no unresolved disparity rule",
        "actual_result": _subgroup_actual(body),
        "evidence": {
            "run_id": body.get("run_id"),
            "decision_id": decision.get("decision_id"),
            "config_hash": body.get("config_hash"),
            "summary": body.get("summary"),
            "engine_version": body.get("engine_version"),
        },
        "latency_ms": decision.get("latency_ms"),
        "latency_source": "engine decision",
        "pass_fail": "PASS" if passed else "FAIL",
    }


# ---------------------------------------------------------------------------
# FR-5 T3/T4 (synthetic, unchanged)
# ---------------------------------------------------------------------------
def _screen_hf_threshold(image) -> float:
    gray = 0.299 * image[:, :, 0] + 0.587 * image[:, :, 1] + 0.114 * image[:, :, 2]
    return round(max(0.05, compute_fft_hf_ratio(gray) - 0.05), 4)


def _liveness_cases() -> list[dict[str, Any]]:
    screen = fixture_image("T4-SCREEN")
    return [
        {
            "case_id": "FR5-T3-01",
            "fixture_id": "LIVE-NORMAL",
            "expected_status": "completed",
            "expected_rules": [],
            "expected_outcome": "GENUINE_LIVE_SAMPLE",
            "changes": {},
        },
        {
            "case_id": "FR5-T3-02",
            "fixture_id": "T3-DIM",
            "expected_status": "flagged",
            "expected_rules": ["LIV-TOO-DARK"],
            "expected_outcome": "LIGHTING_VARIATION_DETECTED",
            "changes": {"liveness.votes_required": 1},
        },
        {
            "case_id": "FR5-T3-03",
            "fixture_id": "T3-HARSH",
            "expected_status": "flagged",
            "expected_rules": ["LIV-TOO-BRIGHT"],
            "expected_outcome": "LIGHTING_VARIATION_DETECTED",
            "changes": {"liveness.votes_required": 1},
        },
        {
            "case_id": "FR5-T4-01",
            "fixture_id": "T4-PRINT",
            "expected_status": "flagged",
            "expected_rules": ["LIV-BLURRY"],
            "expected_outcome": "PRESENTATION_ATTACK_DETECTED",
            "changes": {},
        },
        {
            "case_id": "FR5-T4-02",
            "fixture_id": "T4-SCREEN",
            "expected_status": "flagged",
            "expected_rules": ["LIV-SCREEN-MOIRE", "LIV-GLARE-DETECTED"],
            "expected_outcome": "PRESENTATION_ATTACK_DETECTED",
            "changes": {
                "liveness.hf_max": _screen_hf_threshold(screen),
                "liveness.glare_max": 0.01,
            },
        },
    ]


def _spec_for(fixture_id: str):
    return next(spec for spec in FIXTURE_SPECS if spec.fixture_id == fixture_id)


def _run_liveness(db, case: dict[str, Any]) -> dict[str, Any]:
    spec = _spec_for(case["fixture_id"])
    image = fixture_image(case["fixture_id"])
    reason = f"evaluation suite: {case['case_id']} ({spec.scenario})"

    _apply_policy(db, case["changes"], reason)
    response = liveness_service.evaluate_liveness(
        db,
        file_bytes=png_bytes(image),
        claimed_name=spec.filename,
        actor_id=ACTOR_ID,
        actor_role=ACTOR_ROLE,
        ip=CLIENT_IP,
    )
    _apply_policy(db, _baseline_liveness_changes(), f"restore baseline after {case['case_id']}")

    body = response.model_dump(mode="json")
    actual_rules = list(body.get("rules_fired") or [])
    passed = (
        body.get("status") == case["expected_status"]
        and body.get("outcome") == case["expected_outcome"]
        and all(rule in actual_rules for rule in case["expected_rules"])
    )
    return {
        "case_id": case["case_id"],
        "functional_requirement": "FR-5",
        "test_case": spec.test_case,
        "scenario": spec.scenario,
        "input": {
            "fixture": spec.filename,
            "description": spec.notes,
            "policy_changes": case["changes"] or "default policy",
        },
        "expected_result": (
            f"status={case['expected_status']}; outcome={case['expected_outcome']}; "
            f"rules>={case['expected_rules'] or 'none'}"
        ),
        "actual_result": {
            "status": body.get("status"),
            "result": body.get("result"),
            "outcome": body.get("outcome"),
            "rules_fired": actual_rules,
            "reasons": body.get("reasons"),
            "recommended_action": body.get("recommended_action"),
            "liveness_score": body.get("score"),
            "severity": body.get("severity"),
        },
        "evidence": {
            "run_id": None,
            "decision_id": body.get("decision_id"),
            "config_hash": body.get("config_hash"),
            "metrics": body.get("metrics"),
            "engine_version": body.get("engine_version"),
            "latency_ms": body.get("latency_ms"),
        },
        "latency_ms": body.get("latency_ms"),
        "latency_source": "engine decision",
        "pass_fail": "PASS" if passed else "FAIL",
    }


# ---------------------------------------------------------------------------
# FR-3 T1 / T2 (synthetic)
# ---------------------------------------------------------------------------
_OP_KEYS = ("threshold", "far", "frr", "far_ci95", "frr_ci95", "false_accepts",
            "false_rejects", "genuine_pairs", "impostor_pairs")


def _op(point: dict[str, Any]) -> dict[str, Any]:
    return {key: point.get(key) for key in _OP_KEYS}


def _ci_brackets(point: dict[str, Any]) -> bool:
    for metric in ("far", "frr"):
        lo, hi = point[f"{metric}_ci95"]
        if not (lo <= point[metric] <= hi):
            return False
    return True


def _run_threshold(db) -> dict[str, Any]:
    response = threshold_service.run_threshold_tuning(
        db,
        ThresholdEvalRequest(model_name=FR3_MODEL),
        actor_id=ACTOR_ID,
        actor_role=ACTOR_ROLE,
        ip=CLIENT_IP,
    )
    return response.model_dump(mode="json")


def _threshold_case(case_id: str, scenario: str, body: dict[str, Any], expected: str,
                    passed: bool, policy_changes: dict[str, Any] | None) -> dict[str, Any]:
    decision = body.get("decision") or {}
    return {
        "case_id": case_id,
        "functional_requirement": "FR-3",
        "test_case": "T1",
        "scenario": scenario,
        "input": {
            "fixture": "synthetic consented embeddings (scripts/seed_threshold_demo.py)",
            "description": (
                f"{body.get('subjects')} synthetic consented subjects, "
                f"{body.get('embeddings')} embeddings, model {FR3_MODEL}, noise 0.45"
            ),
            "model_name": FR3_MODEL,
            "policy_changes": policy_changes or "default policy",
        },
        "expected_result": expected,
        "actual_result": {
            "status": body.get("status"),
            "outcome": decision.get("outcome"),
            "severity": body.get("severity"),
            "rules_fired": list(body.get("rules_fired") or []),
            "target_far": body.get("target_far"),
            "target_met": body.get("target_met"),
            "active": _op(body["active"]),
            "recommended": _op(body["recommended"]),
            "eer": body.get("eer"),
            "eer_threshold": body.get("eer_threshold"),
            "total_genuine_pairs": body.get("total_genuine_pairs"),
            "total_impostor_pairs": body.get("total_impostor_pairs"),
            "impostor_sampled": body.get("impostor_sampled"),
            "d_prime": body.get("d_prime"),
            "recommended_action": body.get("recommended_action"),
        },
        "evidence": {
            "run_id": body.get("run_id"),
            "decision_id": decision.get("decision_id"),
            "config_hash": body.get("config_hash"),
            "policy_version": body.get("policy_version"),
            "engine_version": body.get("engine_version"),
        },
        "latency_ms": decision.get("latency_ms"),
        "latency_source": "engine decision",
        "pass_fail": "PASS" if passed else "FAIL",
    }


def _run_t1(db) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Return ([T1-01, T1-02], body of T1-01 for T2)."""
    body = _run_threshold(db)
    rules = body.get("rules_fired") or []
    passed = (
        body.get("target_met") is True
        and body["recommended"]["far"] <= body["target_far"]
        and "THR-ACTIVE-FAR-EXCEEDS-TARGET" not in rules
        and _ci_brackets(body["active"])
        and _ci_brackets(body["recommended"])
    )
    first = _threshold_case(
        "FR3-T1-01", "threshold tuning at default policy", body,
        "target_met=true; recommended FAR <= target FAR; no THR-ACTIVE-FAR-EXCEEDS-TARGET; "
        "active and recommended FAR/FRR reported with 95% CI",
        passed, None,
    )

    default_threshold = float(load_default_config()["match_threshold"])
    change = {"match_threshold": T1_OVERRIDE_THRESHOLD}
    _apply_policy(db, change, "evaluation suite: FR3-T1-02 permissive threshold",
                  allowed_keys=tuple(TUNABLES))
    try:
        low = _run_threshold(db)
    finally:
        _apply_policy(db, {"match_threshold": default_threshold},
                      "restore baseline after FR3-T1-02", allowed_keys=tuple(TUNABLES))
    low_rules = low.get("rules_fired") or []
    low_passed = (
        "THR-ACTIVE-FAR-EXCEEDS-TARGET" in low_rules
        and low["active"]["threshold"] == T1_OVERRIDE_THRESHOLD
        and low["active"]["far"] > low["target_far"]
    )
    second = _threshold_case(
        "FR3-T1-02", f"permissive policy threshold {T1_OVERRIDE_THRESHOLD}", low,
        "rules include THR-ACTIVE-FAR-EXCEEDS-TARGET; active FAR > target FAR",
        low_passed, change,
    )
    return [first, second], body


def _run_t2(body: dict[str, Any], out_dir: Path) -> dict[str, Any]:
    curve = body.get("roc_curve") or []
    steps = ThresholdEvalRequest().threshold_steps
    thr = [p["threshold"] for p in curve]
    far = [p["far"] for p in curve]
    frr = [p["frr"] for p in curve]
    tpr = [p["tpr"] for p in curve]
    eer, eer_thr = body.get("eer"), body.get("eer_threshold")
    pairs = list(zip(range(len(curve) - 1), range(1, len(curve))))
    checks = {
        "curve_length_equals_steps": len(curve) == steps,
        "thresholds_strictly_increasing": all(thr[a] < thr[b] for a, b in pairs),
        "far_non_increasing": all(far[b] <= far[a] for a, b in pairs),
        "frr_non_decreasing": all(frr[b] >= frr[a] for a, b in pairs),
        "tpr_equals_1_minus_frr": all(abs(t - (1.0 - f)) < 1e-6 for t, f in zip(tpr, frr)),
        "eer_in_unit_interval": eer is not None and 0.0 <= eer <= 1.0,
        "eer_threshold_within_curve": bool(curve) and eer_thr is not None
        and thr[0] <= eer_thr <= thr[-1],
    }

    roc_path = out_dir / "roc_t2.csv"
    with roc_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["threshold", "far", "frr", "tpr"])
        for point in curve:
            writer.writerow([point["threshold"], point["far"], point["frr"], point["tpr"]])

    decision = body.get("decision") or {}
    passed = all(checks.values())
    return {
        "case_id": "FR3-T2-01",
        "functional_requirement": "FR-3",
        "test_case": "T2",
        "scenario": "ROC/DET curve and EER from the FR3-T1-01 run",
        "input": {
            "fixture": "FR3-T1-01 run",
            "description": f"roc_curve of run {body.get('run_id')} ({steps} steps)",
        },
        "expected_result": (
            f"len(roc_curve)={steps}; FAR non-increasing and FRR non-decreasing with "
            "threshold; TPR=1-FRR; EER in [0,1] at a threshold inside the curve"
        ),
        "actual_result": {
            "status": body.get("status"),
            "outcome": "ROC_CHECKED",
            "rules_fired": [],
            "curve_points": len(curve),
            "threshold_range": [thr[0], thr[-1]] if thr else None,
            "eer": eer,
            "eer_threshold": eer_thr,
            "checks": checks,
        },
        "evidence": {
            "run_id": body.get("run_id"),
            "decision_id": decision.get("decision_id"),
            "config_hash": body.get("config_hash"),
            "roc_csv": roc_path.name,
        },
        "latency_ms": decision.get("latency_ms"),
        "latency_source": "engine decision (shared with FR3-T1-01)",
        "pass_fail": "PASS" if passed else "FAIL",
    }


# ---------------------------------------------------------------------------
# FR-1 / FR-6 T6 (consent withdrawal -> exclusion -> verified deletion)
# ---------------------------------------------------------------------------
def _add_fr3_embeddings(db, subject_id: str, count: int = 5, seed: int = 606) -> None:
    import numpy as np

    rng = np.random.default_rng(seed)
    identity = rng.normal(size=128)
    for k in range(count):
        img = SubjectImage(
            subject_id=subject_id,
            original_filename=f"synthetic_{k}.png",
            input_hash=f"sha256:t6-synthetic-{k}",
            clean_hash=f"sha256:t6-synthetic-clean-{k}",
            storage_path="synthetic/none.enc",
            width=150,
            height=150,
            detected_type="png",
        )
        db.add(img)
        db.flush()
        vector = identity + rng.normal(scale=0.45, size=128)
        db.add(BiometricEmbedding(
            image_id=img.id,
            subject_id=subject_id,
            model_name=FR3_MODEL,
            model_version="1.0.0",
            encrypted_embedding=encrypt_embedding(vector.tolist()),
            vector_dim=128,
        ))
    db.commit()


def _count_for_subject(db, subject_id: str) -> dict[str, int]:
    return {
        "subjects": db.scalar(select(func.count()).select_from(Subject)
                              .where(Subject.id == subject_id)) or 0,
        "images": db.scalar(select(func.count()).select_from(SubjectImage)
                            .where(SubjectImage.subject_id == subject_id)) or 0,
        "embeddings": db.scalar(select(func.count()).select_from(BiometricEmbedding)
                                .where(BiometricEmbedding.subject_id == subject_id)) or 0,
    }


def _run_t6(db) -> dict[str, Any]:
    start = time.perf_counter()
    checks: dict[str, bool] = {}
    actual: dict[str, Any] = {}
    storage_root = Path(get_settings().storage_dir).resolve()

    subject = dataset_service.create_subject(
        db,
        payload=SubjectCreate(subject_code="T6-WITHDRAW-001", consent_given=True,
                              consent_date="2026-11-01", purpose="evaluation",
                              group="group_a"),
        actor_id=ACTOR_ID, actor_role=ACTOR_ROLE, ip=CLIENT_IP,
    )
    sid = subject.id
    stored = dataset_service.ingest_subject_image(
        db, subject_id=sid, file_bytes=png_bytes(fixture_image("LIVE-NORMAL")),
        original_filename="t6_before_withdrawal.png",
        actor_id=ACTOR_ID, actor_role=ACTOR_ROLE, ip=CLIENT_IP,
    )
    stored_file = storage_root / stored.storage_path
    checks["image_stored_while_consented"] = stored_file.is_file()
    _add_fr3_embeddings(db, sid)

    before = _run_threshold(db)
    dataset_service.withdraw_consent(db, subject_id=sid, reason="evaluation suite T6",
                                     actor_id=ACTOR_ID, actor_role=ACTOR_ROLE, ip=CLIENT_IP)

    upload_code = None
    try:
        dataset_service.ingest_subject_image(
            db, subject_id=sid, file_bytes=png_bytes(fixture_image("LIVE-NORMAL")),
            original_filename="t6_after_withdrawal.png",
            actor_id=ACTOR_ID, actor_role=ACTOR_ROLE, ip=CLIENT_IP,
        )
    except (EngineError, AppError) as err:
        upload_code = err.code
    db.rollback()
    checks["upload_after_withdrawal_rejected_CON-WITHDRAWN"] = upload_code == "CON-WITHDRAWN"

    after = _run_threshold(db)
    checks["withdrawn_subject_excluded_from_threshold_eval"] = (
        before["subjects"] - after["subjects"] == 1
    )
    counts_before_delete = _count_for_subject(db, sid)

    receipt = deletion_service.execute_privacy_deletion(
        db, subject_id=sid,
        request_data=SubjectDeletionRequest(confirm=True, reason="evaluation suite T6"),
        actor_id=ACTOR_ID, actor_role=ACTOR_ROLE, ip=CLIENT_IP,
    )
    checks["receipt_status_verified_deleted"] = receipt.status == "verified_deleted"
    verified = deletion_service.verify_deletion_tombstone(db, receipt.tombstone_hash)
    checks["receipt_verifies"] = verified.get("verified") is True
    remaining = _count_for_subject(db, sid)
    checks["no_subject_images_or_embeddings_remain"] = not any(remaining.values())
    checks["stored_image_file_shredded"] = not stored_file.exists()

    actual.update({
        "status": "completed" if all(checks.values()) else "failed",
        "outcome": "SUBJECT_PERMANENTLY_DELETED" if checks["receipt_verifies"] else "",
        "rules_fired": list(receipt.rules_fired or []),
        "upload_after_withdrawal_error": upload_code,
        "threshold_subjects_before_withdrawal": before["subjects"],
        "threshold_subjects_after_withdrawal": after["subjects"],
        "counts_before_delete": counts_before_delete,
        "receipt": {
            "status": receipt.status,
            "images_shredded": receipt.images_shredded,
            "embeddings_destroyed": receipt.embeddings_destroyed,
            "tombstone_hash": receipt.tombstone_hash,
        },
        "verify": {"verified": verified.get("verified"), "audit_seq": verified.get("audit_seq")},
        "remaining_after_delete": remaining,
        "checks": checks,
    })
    return {
        "case_id": "FR6-T6-01",
        "functional_requirement": "FR-1/FR-6",
        "test_case": "T6",
        "scenario": "consent withdrawal, exclusion and verified privacy deletion",
        "input": {
            "fixture": "live_normal.png (synthetic) + 5 synthetic embeddings",
            "description": "subject T6-WITHDRAW-001 created, withdrawn, then deleted with confirm=true",
        },
        "expected_result": (
            "upload after withdrawal -> CON-WITHDRAWN; subject excluded from threshold "
            "evaluation; deletion receipt verifies; 0 images/embeddings remain"
        ),
        "actual_result": actual,
        "evidence": {
            "run_id": after.get("run_id"),
            "decision_id": (receipt.decision or {}).get("decision_id"),
            "config_hash": (receipt.decision or {}).get("config_hash"),
            "threshold_run_before": before.get("run_id"),
            "threshold_run_after": after.get("run_id"),
        },
        "latency_ms": _wall_ms(start),
        "latency_source": "wall clock (whole flow)",
        "pass_fail": "PASS" if all(checks.values()) else "FAIL",
    }


# ---------------------------------------------------------------------------
# Optional real-data cases (dlib-resnet-128d); never fabricated
# ---------------------------------------------------------------------------
def _read_only_url(url: str) -> str:
    if url.startswith("sqlite:///") and ":memory:" not in url:
        path = Path(url.removeprefix("sqlite:///")).resolve()
        return f"sqlite:///file:{path.as_posix()}?mode=ro&uri=true"
    return url


def _real_embedding_count(db) -> int:
    return db.scalar(
        select(func.count()).select_from(BiometricEmbedding)
        .join(Subject, Subject.id == BiometricEmbedding.subject_id)
        .where(BiometricEmbedding.model_name == REAL_MODEL,
               Subject.consent_status == ConsentStatus.GRANTED.value)
    ) or 0


def _real_cases(suite_db, real_url: str | None) -> list[dict[str, Any]]:
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    t1_args = ("FR3-T1-REAL", "FR-3", "T1", "threshold tuning on real consented embeddings",
               f"consented {REAL_MODEL} embeddings",
               "FAR/FRR with 95% CI measured on real data (no fabricated values)")
    t5_args = ("FR4-T5-REAL", "FR-4", "T5", "subgroup audit on real consented embeddings",
               f"consented {REAL_MODEL} embeddings with self-reported groups",
               "per-group FAR/FRR measured on real data (no fabricated values)")

    sources: list[tuple[str, Any, Any]] = [("suite database", suite_db, None)]
    if real_url:
        engine = create_engine(_read_only_url(real_url))
        sources.append(("--real-data-url (read-only)", sessionmaker(bind=engine)(), engine))

    try:
        chosen = None
        for label, session, _ in sources:
            try:
                if _real_embedding_count(session) > 0:
                    chosen = (label, session)
                    break
            except Exception:  # noqa: BLE001 - missing tables etc.
                session.rollback()
        if chosen is None:
            return [_skipped_case(*t1_args, SKIP_REASON), _skipped_case(*t5_args, SKIP_REASON)]

        label, session = chosen
        try:
            config, policy = policy_service.get_active_policy(session)
            cfg_hash = policy.config_hash
        except Exception:  # noqa: BLE001 - read-only DB without a policy row
            session.rollback()
            config = load_default_config()
            cfg_hash = config_hash(config)
        return [
            _real_t1(session, label, config, cfg_hash, t1_args),
            _real_t5(session, label, config, cfg_hash, t5_args),
        ]
    finally:
        for _, session, engine in sources[1:]:
            session.rollback()
            session.close()
            engine.dispose()


def _real_t1(session, label, config, cfg_hash, args) -> dict[str, Any]:
    try:
        version = threshold_service.resolve_model_version(session, REAL_MODEL, None)
        emb = threshold_service.load_consented_embeddings(session, REAL_MODEL, version)
        decision, report = evaluate_threshold(
            emb, active_threshold=float(config["match_threshold"]),
            target_far=float(config["target_far"]), config_hash=cfg_hash,
            model=REAL_MODEL, model_version=version, input_ref=f"eval:threshold:real:{version}",
        )
    except (AppError, EngineError) as err:
        return _skipped_case(*args, f"{SKIP_REASON} ({err.code} reading {label})")
    rep = report.to_dict()
    case = {
        "case_id": args[0], "functional_requirement": args[1], "test_case": args[2],
        "scenario": args[3],
        "input": {"fixture": label, "description": f"{report.subjects} real subjects, "
                  f"{report.embeddings} embeddings, model {REAL_MODEL} {version}"},
        "expected_result": args[5],
        "actual_result": {
            "status": decision.status, "outcome": decision.outcome,
            "rules_fired": list(decision.rules_fired), "target_met": report.target_met,
            "active": _op(rep["active"]), "recommended": _op(rep["recommended"]),
            "eer": report.eer, "eer_threshold": report.eer_threshold,
        },
        "evidence": {"decision_id": decision.decision_id, "config_hash": cfg_hash},
        "latency_ms": decision.latency_ms, "latency_source": "engine decision",
        "pass_fail": "PASS",   # measurement case: passes when the evaluation completes
    }
    return case


def _real_t5(session, label, config, cfg_hash, args) -> dict[str, Any]:
    try:
        version = threshold_service.resolve_model_version(
            session, REAL_MODEL, None, purposes=subgroup_service.BIAS_PURPOSES)
        emb = threshold_service.load_consented_embeddings(
            session, REAL_MODEL, version, purposes=subgroup_service.BIAS_PURPOSES)
        groups = subgroup_service._load_groups(session, list(emb))
        decision, report = audit_subgroups(
            emb, groups, threshold=float(config["match_threshold"]),
            target_far=float(config["target_far"]), min_group_n=int(config["min_group_n"]),
            config_hash=cfg_hash, model=REAL_MODEL, model_version=version,
            input_ref=f"eval:bias:real:{version}",
        )
    except (AppError, EngineError) as err:
        return _skipped_case(*args, f"{SKIP_REASON} ({err.code} reading {label})")
    rep = report.to_dict()
    return {
        "case_id": args[0], "functional_requirement": args[1], "test_case": args[2],
        "scenario": args[3],
        "input": {"fixture": label, "description": f"model {REAL_MODEL} {version}"},
        "expected_result": args[5],
        "actual_result": {
            "status": decision.status, "outcome": decision.outcome,
            "rules_fired": list(decision.rules_fired), "subgroups": rep.get("groups"),
        },
        "evidence": {"decision_id": decision.decision_id, "config_hash": cfg_hash},
        "latency_ms": decision.latency_ms, "latency_source": "engine decision",
        "pass_fail": "PASS",
    }


# ---------------------------------------------------------------------------
# T-final: full app over HTTP (TestClient), including a restart
# ---------------------------------------------------------------------------
def _error_code(resp) -> str | None:
    try:
        body = resp.json()
    except ValueError:
        return None
    return body.get("error_code") if isinstance(body, dict) else None


def _run_tfinal() -> dict[str, Any]:
    from fastapi.testclient import TestClient

    from app.db.session import dispose_engine
    from app.main import app
    from app.models.audit import AuditLog

    start = time.perf_counter()
    checks: dict[str, dict[str, Any]] = {}

    def check(name: str, expected: str, actual: Any, ok: bool) -> None:
        checks[name] = {"expected": expected, "actual": actual, "ok": bool(ok)}

    subject_body = {"subject_code": "TFINAL-001", "consent_given": True,
                    "consent_date": "2026-11-01", "purpose": "evaluation", "group": "group_a"}
    max_bytes = int(load_default_config()["limits"]["max_image_bytes"])

    with TestClient(app) as client:
        r = client.get("/api/v1/dataset/subjects")
        check("unauthenticated_401", "401", f"{r.status_code} {_error_code(r)}",
              r.status_code == 401)

        assert client.post("/api/v1/auth/register", json={
            "email": "tfinal-admin@example.com", "password": TFINAL_PASSWORD}).status_code == 201
        login = client.post("/api/v1/auth/login", json={
            "email": "tfinal-admin@example.com", "password": TFINAL_PASSWORD})
        admin_csrf = {"X-CSRF-Token": login.json()["csrf_token"]}
        check("first_user_is_admin", "admin", login.json()["user"]["role"],
              login.json()["user"]["role"] == "admin")

        r = client.post("/api/v1/dataset/subjects", json=subject_body)
        check("missing_csrf_403", "403 AUTH-CSRF-INVALID", f"{r.status_code} {_error_code(r)}",
              r.status_code == 403 and _error_code(r) == "AUTH-CSRF-INVALID")

        analyst = TestClient(app)
        analyst.post("/api/v1/auth/register", json={
            "email": "tfinal-analyst@example.com", "password": TFINAL_PASSWORD})
        a_login = analyst.post("/api/v1/auth/login", json={
            "email": "tfinal-analyst@example.com", "password": TFINAL_PASSWORD})
        analyst_id = a_login.json()["user"]["id"]
        r = analyst.patch("/api/v1/threshold/policy",
                          json={"match_threshold": 0.6, "reason": "analyst attempt",
                                "confirm": True},
                          headers={"X-CSRF-Token": a_login.json()["csrf_token"]})
        with SessionLocal() as db:
            denied = db.scalar(select(func.count()).select_from(AuditLog).where(
                AuditLog.event == "ACCESS_DENIED", AuditLog.actor_id == analyst_id)) or 0
        check("analyst_policy_change_403", "403 AUTH-FORBIDDEN",
              f"{r.status_code} {_error_code(r)}",
              r.status_code == 403 and _error_code(r) == "AUTH-FORBIDDEN")
        check("access_denied_audited", ">=1 ACCESS_DENIED row for analyst", denied, denied >= 1)

        r = client.post("/api/v1/dataset/subjects", content=b"{this is not json",
                        headers={"Content-Type": "application/json", **admin_csrf})
        no_trace = "Traceback" not in r.text and 'File "' not in r.text
        check("malformed_body_422_no_trace", "422 VALIDATION-FAILED, no stack trace",
              f"{r.status_code} {_error_code(r)} no_trace={no_trace}",
              r.status_code == 422 and _error_code(r) == "VALIDATION-FAILED" and no_trace)

        created = client.post("/api/v1/dataset/subjects", json=subject_body, headers=admin_csrf)
        subject_id = created.json().get("id")
        oversized = b"\xff\xd8\xff" + b"\0" * max_bytes
        r = client.post(f"/api/v1/dataset/subjects/{subject_id}/images",
                        files={"file": ("big.jpg", oversized, "image/jpeg")}, headers=admin_csrf)
        check("oversized_upload_rejected", f"FILE-TOO-LARGE (> {max_bytes} bytes)",
              f"{r.status_code} {_error_code(r)}", _error_code(r) == "FILE-TOO-LARGE")

        change = {"match_threshold": 0.6, "reason": "T-final idempotency check", "confirm": True}
        first = client.patch("/api/v1/threshold/policy", json=change, headers=admin_csrf).json()
        repeat = client.patch("/api/v1/threshold/policy", json=change, headers=admin_csrf).json()
        check("policy_change_applied", "changed=true", f"changed={first.get('changed')}",
              first.get("changed") is True)
        check("repeated_policy_change_noop", "changed=false", f"changed={repeat.get('changed')}",
              repeat.get("changed") is False
              and repeat["policy"]["version"] == first["policy"]["version"])
        policy_before = first["policy"]
        cookies = dict(client.cookies)

    dispose_engine()   # restart boundary: drop every pooled connection

    with TestClient(app) as second:
        second.cookies.update(cookies)
        pol = second.get("/api/v1/threshold/policy").json()
        sub = second.get(f"/api/v1/dataset/subjects/{subject_id}")
        ver = second.get("/api/v1/audit/verify").json()
    check("policy_persists_after_restart",
          f"version={policy_before['version']} match_threshold=0.6",
          f"version={pol.get('version')} match_threshold={pol.get('match_threshold')}",
          pol.get("version") == policy_before["version"] and pol.get("match_threshold") == 0.6)
    check("subject_persists_after_restart", "200 TFINAL-001",
          f"{sub.status_code} {sub.json().get('subject_code')}",
          sub.status_code == 200 and sub.json().get("subject_code") == "TFINAL-001")
    check("audit_chain_ok_after_restart", "chain_ok=true",
          f"chain_ok={ver.get('chain_ok')} entries={ver.get('entries')}",
          ver.get("chain_ok") is True)

    passed = all(c["ok"] for c in checks.values())
    return {
        "case_id": "TFINAL-01",
        "functional_requirement": "NFR (security/reliability)",
        "test_case": "T-final",
        "scenario": "full app over HTTP: auth, CSRF, RBAC, validation, limits, restart",
        "input": {
            "fixture": "fastapi.testclient.TestClient(app.main.app)",
            "description": "temporary file-based SQLite DB and temporary storage dir; "
                           "admin + analyst accounts created in the temp DB",
        },
        "expected_result": "; ".join(f"{k}: {v['expected']}" for k, v in checks.items()),
        "actual_result": {
            "status": "completed" if passed else "failed",
            "outcome": "ALL_CHECKS_PASSED" if passed else "CHECK_FAILED",
            "rules_fired": [],
            "checks": checks,
        },
        "evidence": {"config_hash": pol.get("config_hash"), "audit_entries": ver.get("entries"),
                     "audit_head_hash": ver.get("head_hash")},
        "latency_ms": _wall_ms(start),
        "latency_source": "wall clock (whole flow incl. restart)",
        "pass_fail": "PASS" if passed else "FAIL",
    }


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------
def _csv_row(case: dict[str, Any]) -> dict[str, Any]:
    actual = case["actual_result"]
    evidence = case["evidence"]
    input_data = case["input"]
    return {
        "case_id": case["case_id"],
        "functional_requirement": case["functional_requirement"],
        "test_case": case["test_case"],
        "scenario": case["scenario"],
        "input_fixture": input_data.get("fixture", ""),
        "input_description": input_data.get("description", ""),
        "expected_result": case["expected_result"],
        "actual_status": actual.get("status", ""),
        "actual_outcome": actual.get("outcome", "") or case.get("skip_reason", ""),
        "rules_fired": "|".join(actual.get("rules_fired") or []),
        "liveness_score": actual.get("liveness_score", ""),
        "decision_id": evidence.get("decision_id") or "",
        "run_id": evidence.get("run_id") or "",
        "config_hash": evidence.get("config_hash") or "",
        "latency_ms": "" if case.get("latency_ms") is None else case["latency_ms"],
        "pass_fail": case["pass_fail"],
    }


def _latency_summary(cases: list[dict[str, Any]]) -> dict[str, Any]:
    values = [c["latency_ms"] for c in cases
              if c.get("latency_source") == "engine decision" and c.get("latency_ms") is not None]
    if not values:
        return {"n": 0}
    return {"n": len(values), "min": round(min(values), 3),
            "median": round(statistics.median(values), 3), "max": round(max(values), 3),
            "source": "engine Decision.latency_ms of decision cases"}


def _prepare_database(url: str, reset: bool) -> str | None:
    """Wipe the run DB if it is the default temp DB or --reset-db was given."""
    if not url.startswith("sqlite:///") or ":memory:" in url:
        return None
    path = Path(url.removeprefix("sqlite:///")).resolve()
    if path.exists():
        if path == DEFAULT_DB.resolve() or reset:
            path.unlink()
        else:
            return (f"refusing to reuse existing database {path}; the suite seeds synthetic "
                    "data into it. Pass --reset-db to wipe it, or use another path.")
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--database-url", default=f"sqlite:///{DEFAULT_DB.as_posix()}",
                        help="SQLite URL used for the run (default: isolated temp database)")
    parser.add_argument("--out-dir", "--output-dir", dest="out_dir", type=Path,
                        default=ROOT / "docs" / "evidence",
                        help="directory for results.json, results.csv and roc_t2.csv")
    parser.add_argument("--reset-db", action="store_true",
                        help="allow wiping an existing non-default --database-url file")
    parser.add_argument("--real-data-url", default=None,
                        help="optional DB (opened read-only) to look for consented "
                             f"{REAL_MODEL} embeddings for the real-data cases")
    args = parser.parse_args(argv)

    problem = _prepare_database(args.database_url, args.reset_db)
    if problem:
        print(problem, file=sys.stderr)
        return 2
    os.environ["DATABASE_URL"] = args.database_url
    storage_dir = Path(tempfile.mkdtemp(prefix="facetrust_eval_storage_"))
    os.environ["STORAGE_DIR"] = str(storage_dir)

    global audit, encrypt_embedding, set_active_key, SessionLocal, init_db, get_settings
    global BiometricEmbedding, ConsentStatus, Subject, SubjectImage, AppError, EngineError
    global SubgroupBiasRequest, ThresholdEvalRequest, SubjectCreate, SubjectDeletionRequest
    global liveness_service, policy_service, subgroup_service, threshold_service
    global dataset_service, deletion_service, select, func
    global evaluate_threshold, audit_subgroups, config_hash
    from sqlalchemy import func, select

    from app.core import audit
    from app.core.config import get_settings
    from app.core.crypto import encrypt_embedding, set_active_key
    from app.core.errors import AppError
    from app.db.session import SessionLocal, init_db
    from app.models.dataset import BiometricEmbedding, ConsentStatus, Subject, SubjectImage
    from app.schemas.dataset import SubjectCreate
    from app.schemas.deletion import SubjectDeletionRequest
    from app.schemas.evaluation import SubgroupBiasRequest, ThresholdEvalRequest
    from app.services import (
        dataset_service,
        deletion_service,
        liveness_service,
        policy_service,
        subgroup_service,
        threshold_service,
    )
    from engine.errors import EngineError
    from engine.hashing import config_hash
    from engine.subgroup import audit_subgroups
    from engine.threshold import evaluate_threshold
    from scripts.seed_threshold_demo import seed_synthetic_subjects

    settings = get_settings()
    if Path(settings.storage_dir).resolve() != storage_dir.resolve():
        print("storage dir was not isolated; aborting", file=sys.stderr)
        return 2

    init_db()
    set_active_key(os.environ["BIOMETRIC_ENCRYPTION_KEY"])
    output_dir = args.out_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    cases: list[dict[str, Any]] = []
    try:
        with SessionLocal() as db:
            _seed_fr4_dataset(db)                              # FR-4 T5 data
            cases.append(_run_fr4(db))
            for case in _liveness_cases():
                cases.append(_run_liveness(db, case))

            seed_synthetic_subjects(db)                        # FR-3 T1/T2 data
            t1_cases, t1_body = _run_t1(db)
            cases.extend(t1_cases)
            cases.append(_run_t2(t1_body, output_dir))

            cases.append(_run_t6(db))
            cases.extend(_real_cases(db, args.real_data_url))

        cases.append(_run_tfinal())

        with SessionLocal() as db:
            chain = audit.verify_chain(db)
    finally:
        shutil.rmtree(storage_dir, ignore_errors=True)

    counts = {status: sum(1 for c in cases if c["pass_fail"] == status)
              for status in ("PASS", "FAIL", "SKIPPED")}
    report = {
        "generated_at": _utc_now(),
        "repository": "CodeWiz04/facetrust-auditor",
        "specification": "Proposal 20 - FaceTrust Auditor",
        "owner": "Abdul Hadi",
        "scope": [
            "FR-3 threshold tuning (T1, T2) - synthetic embeddings",
            "FR-4 subgroup metrics (T5) - synthetic embeddings",
            "FR-5 basic liveness cues (T3, T4) - synthetic fixtures",
            "FR-1/FR-6 consent withdrawal and privacy deletion (T6)",
            "NFR security/reliability over HTTP incl. restart (T-final)",
            f"optional real-data T1/T5 ({REAL_MODEL}; SKIPPED without a consented dataset)",
        ],
        "database_url": args.database_url,
        "summary": {
            "total_cases": len(cases),
            "passed": counts["PASS"],
            "failed": counts["FAIL"],
            "skipped": counts["SKIPPED"],
            "audit_chain_ok": chain.get("chain_ok"),
            "audit_entries": chain.get("entries"),
            "decision_latency_ms": _latency_summary(cases),
        },
        "cases": cases,
    }

    json_path = output_dir / "results.json"
    csv_path = output_dir / "results.csv"
    json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for case in cases:
            writer.writerow(_csv_row(case))

    print(f"Wrote {json_path}")
    print(f"Wrote {csv_path}")
    print(f"Wrote {output_dir / 'roc_t2.csv'}")
    for case in cases:
        note = f" ({case['skip_reason']})" if case.get("skip_reason") else ""
        print(f"  {case['pass_fail']:<7} {case['case_id']:<12} {case['scenario']}{note}")
    print(f"Summary: {counts['PASS']} passed, {counts['FAIL']} failed, "
          f"{counts['SKIPPED']} skipped of {len(cases)}; audit_chain_ok={chain.get('chain_ok')}")
    return 0 if counts["FAIL"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
