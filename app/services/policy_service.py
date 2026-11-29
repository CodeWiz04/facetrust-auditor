"""Append-only policy administration backed solely by policy_versions."""

from __future__ import annotations

import json
from typing import Any, Iterable

from sqlalchemy import desc, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core import audit
from app.core.errors import AppError
from app.core.time import utcnow
from app.models.policy import PolicyVersion
from app.schemas.policy import (
    ChangeRecord,
    PolicyHistoryResponse,
    PolicyResponse,
    PolicyUpdateResponse,
    PolicyVersionSummary,
)
from engine.errors import EngineError
from engine.hashing import canonical_json, config_hash
from engine.policy import TUNABLES, load_default_config, update_config, validate_config


def _latest(db: Session) -> PolicyVersion | None:
    return db.scalar(select(PolicyVersion).order_by(desc(PolicyVersion.version)).limit(1))


def _seed(db: Session) -> PolicyVersion:
    config = load_default_config()
    row = PolicyVersion(
        version=int(config["config_version"]),
        config_json=canonical_json(config),
        config_hash=config_hash(config),
        changes_json="[]",
        reason="Initial policy loaded from engine/config/defaults.json",
        created_by=None,
        created_at=utcnow(),
    )
    db.add(row)
    db.flush()
    audit.record(
        db,
        event="CONFIG_INITIALIZED",
        actor_id=None,
        actor_role="system",
        payload={"version": row.version, "config_hash": row.config_hash},
    )
    return row


def get_active_policy(db: Session) -> tuple[dict[str, Any], PolicyVersion]:
    row = _latest(db) or _seed(db)
    try:
        config = json.loads(row.config_json)
    except (TypeError, ValueError):
        raise AppError("CFG-INTEGRITY", detail=f"policy v{row.version} is not valid JSON")
    if config_hash(config) != row.config_hash:
        raise AppError("CFG-INTEGRITY", detail=f"policy v{row.version} hash mismatch")
    try:
        validate_config(config)
    except EngineError as exc:
        raise AppError("CFG-INTEGRITY", detail=f"policy v{row.version} invalid: {exc.code}")
    return config, row


def get_active_config(db: Session) -> dict[str, Any]:
    return get_active_policy(db)[0]


def get_policy_response(db: Session) -> PolicyResponse:
    config, row = get_active_policy(db)
    return PolicyResponse(
        config_version=row.version,
        config_hash=row.config_hash,
        config=config,
        tunables=sorted(TUNABLES),
        applied_by=row.created_by,
        applied_at=row.created_at,
    )


def update_system_policy(
    db: Session,
    changes: dict[str, Any],
    actor_id: str | None = None,
    actor_role: str | None = None,
    ip: str | None = None,
    reason: str = "",
    confirm: bool = False,
) -> PolicyUpdateResponse:
    if confirm is not True:
        raise AppError("CFG-CONFIRMATION-REQUIRED", detail="confirm must be true")
    row, records = apply_changes(
        db,
        changes=changes,
        reason=reason,
        actor_id=actor_id or "unknown",
        actor_role=actor_role or "admin",
        ip=ip,
        allowed_keys=tuple(TUNABLES),
    )
    config = json.loads(row.config_json)
    return PolicyUpdateResponse(
        config_version=row.version,
        config_hash=row.config_hash,
        changes=[ChangeRecord(key=r["key"], old=r["old"], new=r["new"]) for r in records],
        config=config,
        applied_by=row.created_by,
        applied_at=row.created_at,
    )


def get_policy_history(db: Session, limit: int = 50) -> PolicyHistoryResponse:
    get_active_policy(db)
    rows = list(db.scalars(
        select(PolicyVersion).order_by(desc(PolicyVersion.version)).limit(limit)
    ).all())
    latest = _latest(db)
    items = []
    for row in rows:
        try:
            raw_changes = json.loads(row.changes_json or "[]")
        except (TypeError, ValueError):
            raw_changes = []
        changes = [
            ChangeRecord(key=c["key"], old=c.get("old"), new=c.get("new"))
            for c in raw_changes
            if isinstance(c, dict) and "key" in c
        ]
        items.append(PolicyVersionSummary(
            config_version=row.version,
            config_hash=row.config_hash,
            changes=changes,
            is_active=(latest is not None and row.version == latest.version),
            applied_by=row.created_by,
            applied_at=row.created_at,
        ))
    return PolicyHistoryResponse(items=items, total=len(items))


def list_policy_versions(
    db: Session,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[PolicyVersion], int]:
    get_active_policy(db)
    rows = list(db.scalars(
        select(PolicyVersion)
        .order_by(desc(PolicyVersion.version))
        .limit(limit)
        .offset(offset)
    ).all())
    total = len(list(db.scalars(select(PolicyVersion.id)).all()))
    return rows, total


def apply_changes(
    db: Session,
    *,
    changes: dict[str, Any],
    reason: str,
    actor_id: str,
    actor_role: str,
    ip: str | None,
    expected_version: int | None = None,
    source_run_id: str | None = None,
    allowed_keys: Iterable[str] = tuple(TUNABLES),
) -> tuple[PolicyVersion, list[dict[str, Any]]]:
    config, current = get_active_policy(db)
    if expected_version is not None and expected_version != current.version:
        raise AppError(
            "CFG-VERSION-CONFLICT",
            detail=f"expected v{expected_version}, active v{current.version}",
        )

    unknown = [key for key in changes if key not in set(allowed_keys)]
    if unknown:
        raise EngineError("CFG-UNKNOWN-KEY", f"not changeable: {unknown[:5]}")

    new_config, records = update_config(config, changes)
    if not records:
        return current, []

    row = PolicyVersion(
        version=int(new_config["config_version"]),
        config_json=canonical_json(new_config),
        config_hash=config_hash(new_config),
        changes_json=canonical_json(records),
        reason=reason,
        source_run_id=source_run_id,
        created_by=actor_id,
        created_at=utcnow(),
    )
    db.add(row)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise AppError("CFG-VERSION-CONFLICT", detail="concurrent policy update")

    audit.record(
        db,
        event="CONFIG_CHANGED",
        actor_id=actor_id,
        actor_role=actor_role,
        ip=ip,
        payload={
            "module": "policy",
            "version_from": current.version,
            "version_to": row.version,
            "config_hash_before": current.config_hash,
            "config_hash_after": row.config_hash,
            "changes": records,
            "reason": reason,
            "source_run_id": source_run_id,
        },
    )
    return row, records


def policy_to_dict(
    row: PolicyVersion,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if config is None:
        config = json.loads(row.config_json)
    try:
        changes = json.loads(row.changes_json or "[]")
    except (TypeError, ValueError):
        changes = []
    return {
        "version": row.version,
        "config_hash": row.config_hash,
        "match_threshold": float(config["match_threshold"]),
        "target_far": float(config["target_far"]),
        "changes": changes,
        "reason": row.reason,
        "source_run_id": row.source_run_id,
        "created_by": row.created_by,
        "created_at": row.created_at,
    }
