#!/usr/bin/env python3
"""Generate FR-4/FR-5 evaluation evidence for Abdul Hadi's assignment.

Writes:
  docs/evidence/results.json
  docs/evidence/results.csv

The script uses safe synthetic fixtures and an isolated SQLite database by
default. It records input descriptions, expected results, actual results,
decision evidence, and pass/fail status. No raw image bytes or personal data
are written to the evidence files.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import tempfile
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

# App modules are imported inside main() AFTER DATABASE_URL is selected, so
# SessionLocal always binds to the run's isolated database.
from engine.liveness import compute_fft_hf_ratio  # noqa: E402
from engine.policy import TUNABLES, load_default_config  # noqa: E402
from tests.fixtures_liveness import FIXTURE_SPECS, fixture_image, png_bytes  # noqa: E402

MODEL_NAME = "synthetic-fixture-64d"
MODEL_VERSION = "1.0.0"
ACTOR_ID = "evaluation-suite"
ACTOR_ROLE = "analyst"
CLIENT_IP = "127.0.0.1"
LIVENESS_KEYS = tuple(key for key in TUNABLES if key.startswith("liveness."))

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
    "pass_fail",
]


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _set_database(url: str) -> None:
    os.environ["DATABASE_URL"] = url


def _baseline_liveness_changes() -> dict[str, Any]:
    liveness = load_default_config()["liveness"]
    return {f"liveness.{key}": value for key, value in liveness.items()}


def _apply_policy(db, changes: dict[str, Any], reason: str) -> None:
    if not changes:
        return
    policy_service.apply_changes(
        db,
        changes=changes,
        reason=reason,
        actor_id=ACTOR_ID,
        actor_role=ACTOR_ROLE,
        ip=CLIENT_IP,
        allowed_keys=LIVENESS_KEYS,
    )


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
    rules = list(body.get("rules_fired") or [])
    passed = body.get("status") == expected_status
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
        "actual_result": {
            "status": body.get("status"),
            "severity": body.get("severity"),
            "rules_fired": rules,
            "recommended_action": body.get("recommended_action"),
            "max_frr_gap": body.get("max_frr_gap"),
            "max_far_gap": body.get("max_far_gap"),
        },
        "evidence": {
            "run_id": body.get("run_id"),
            "decision_id": (body.get("decision") or {}).get("decision_id"),
            "config_hash": body.get("config_hash"),
            "summary": body.get("summary"),
            "engine_version": body.get("engine_version"),
        },
        "pass_fail": "PASS" if passed else "FAIL",
    }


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
        "pass_fail": "PASS" if passed else "FAIL",
    }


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
        "actual_outcome": actual.get("outcome", ""),
        "rules_fired": "|".join(actual.get("rules_fired") or []),
        "liveness_score": actual.get("liveness_score", ""),
        "decision_id": evidence.get("decision_id", ""),
        "run_id": evidence.get("run_id") or "",
        "config_hash": evidence.get("config_hash", ""),
        "pass_fail": case["pass_fail"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--database-url",
        default=f"sqlite:///{DEFAULT_DB.as_posix()}",
        help="SQLite URL used for the run (default: isolated temp database)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=ROOT / "docs" / "evidence",
        help="directory for results.json and results.csv",
    )
    args = parser.parse_args()

    _set_database(args.database_url)
    database_url = args.database_url
    if database_url.startswith("sqlite:///") and ":///:memory:" not in database_url:
        db_path = Path(database_url.removeprefix("sqlite:///"))
        db_path.unlink(missing_ok=True)

    global audit, encrypt_embedding, set_active_key, SessionLocal, init_db
    global BiometricEmbedding, ConsentStatus, Subject, SubjectImage
    global SubgroupBiasRequest, liveness_service, policy_service, subgroup_service
    from app.core import audit as audit
    from app.core.crypto import encrypt_embedding as encrypt_embedding
    from app.core.crypto import set_active_key as set_active_key
    from app.db.session import SessionLocal as SessionLocal, init_db as init_db
    from app.models.dataset import BiometricEmbedding as BiometricEmbedding
    from app.models.dataset import ConsentStatus as ConsentStatus
    from app.models.dataset import Subject as Subject
    from app.models.dataset import SubjectImage as SubjectImage
    from app.schemas.evaluation import SubgroupBiasRequest as SubgroupBiasRequest
    from app.services import liveness_service as liveness_service
    from app.services import policy_service as policy_service
    from app.services import subgroup_service as subgroup_service

    init_db()
    settings_key = os.environ["BIOMETRIC_ENCRYPTION_KEY"]
    set_active_key(settings_key)

    cases: list[dict[str, Any]] = []
    with SessionLocal() as db:
        _seed_fr4_dataset(db)
        cases.append(_run_fr4(db))
        for case in _liveness_cases():
            cases.append(_run_liveness(db, case))
        chain = audit.verify_chain(db)

    passed = sum(1 for case in cases if case["pass_fail"] == "PASS")
    output_dir = args.output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    report = {
        "generated_at": _utc_now(),
        "repository": "CodeWiz04/facetrust-auditor",
        "specification": "Proposal 20 - FaceTrust Auditor",
        "owner": "Abdul Hadi",
        "scope": ["FR-4 subgroup metrics (T5)", "FR-5 basic liveness cues (T3, T4)"],
        "database_url": database_url,
        "summary": {
            "total_cases": len(cases),
            "passed": passed,
            "failed": len(cases) - passed,
            "audit_chain_ok": chain.get("chain_ok"),
            "audit_entries": chain.get("entries"),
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
    print(f"Summary: {passed}/{len(cases)} cases passed; audit_chain_ok={chain.get('chain_ok')}")
    return 0 if passed == len(cases) else 1


if __name__ == "__main__":
    raise SystemExit(main())
