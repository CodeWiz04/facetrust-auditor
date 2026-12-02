# FaceTrust Auditor — Final Report

**Project:** Proposal 20 — FaceTrust Auditor: Recognition Bias and Spoofing Lab  
**Course:** Information Security (Class 2, Group 5)  
**Repository:** `CodeWiz04/facetrust-auditor`

---

## 1. Executive Summary
FaceTrust Auditor is a locally demonstrable, consent-based facial recognition security laboratory. It implements all six required functional modules (**FR-1** through **FR-6**), enforces server-side RBAC, CSRF protection, encryption at rest, and tamper-evident audit logging, and passes **473 automated tests** (1 skipped for optional `dlib` when absent) with **0 failures**.

---

## 2. Objectives → Evidence Mapping

| Objective | Implementation | Evidence |
|---|---|---|
| **1. Complete input-to-result workflow** | Layered FastAPI + pure-Python `engine/` + SQLite + Vite frontend | [BACKEND_API.md](BACKEND_API.md), `tests/test_routes_mounted.py` |
| **2. Explainable decisions & evidence** | `engine/decision.py` (`rules_fired`, `reasons`, `config_hash`, `model_version`) | `tests/test_liveness.py`, `tests/test_threshold_api.py` |
| **3. Threat-model-aligned protection** | Fernet encryption at rest, Argon2/PBKDF2 passwords, CSRF, RBAC, hash-chained `AuditLog` | [ARCHITECTURE_AND_THREAT_MODEL.md](ARCHITECTURE_AND_THREAT_MODEL.md), `tests/test_backend_hardening.py` |
| **4. Repeatable positive/negative/misuse tests** | T1–T6 & T-final automated suite | [TEST_PLAN_AND_RESULTS.md](TEST_PLAN_AND_RESULTS.md) (`473 passed, 1 skipped`) |

---

## 3. Functional Requirements Status

| Requirement | Module & Key Files | Status & Evidence |
|---|---|---|
| **FR-1: Consented dataset management** | `app/api/v1/dataset.py`, `app/services/dataset_service.py` | ✅ Complete (`tests/test_dataset_api.py`, `tests/test_step2_consent.py`) |
| **FR-2: Embeddings** | `app/services/embedding_service.py`, `engine/embeddings.py` | ✅ Complete (`tests/test_step3_embeddings.py`) |
| **FR-3: Threshold tuning** | `app/api/v1/thresholds.py`, `engine/threshold.py` | ✅ Complete (`tests/test_threshold_api.py`, [THRESHOLD_TUNING.md](THRESHOLD_TUNING.md)) |
| **FR-4: Subgroup metrics** | `app/api/v1/subgroups.py`, `engine/subgroup.py` | ✅ Complete (`tests/test_subgroup_api.py`, [FR4_SUBGROUP_METRICS.md](FR4_SUBGROUP_METRICS.md)) |
| **FR-5: Basic liveness cues** | `app/api/v1/liveness.py`, `engine/liveness.py` | ✅ Complete (`tests/test_liveness.py`, `tests/test_liveness_scenarios.py`) |
| **FR-6: Privacy-preserving deletion** | `app/api/v1/deletion.py`, `app/services/deletion_service.py` | ✅ Complete (`tests/test_deletion_api.py`, [FR6_PRIVACY_DELETION.md](FR6_PRIVACY_DELETION.md)) |

---

## 4. Non-Functional & Security Requirements
- **Authentication & RBAC:** Server-side `admin`, `analyst`, and `auditor` roles enforced via `require_roles_audited`.
- **CSRF & Rate Limiting:** `require_csrf` and `enforce(...)` on state-changing and sensitive endpoints.
- **Sanitized Exports:** `GET /api/v1/reports/json|csv` and `GET /api/v1/evaluations/{id}/export` omit all PII, suppress groups with `< 3` subjects, and include a deterministic `report_integrity_hash`.
- **Audit Chain:** `GET /api/v1/audit/verify` and `scripts/verify_audit_chain.py` verify SHA-256 hash-chain integrity.

---

## 5. Measured Results & Limitations
- **Automated Test Suite:** `python -m pytest -q` → **473 passed, 1 skipped, 0 failed**.
- **Detailed Metrics (T1–T6, T-final):** Recorded in [TEST_PLAN_AND_RESULTS.md](TEST_PLAN_AND_RESULTS.md) and `docs/evidence/`.
- **Limitations & Ethics:** Documented in [LIMITATIONS_AND_ETHICS.md](LIMITATIONS_AND_ETHICS.md).

---

## 6. Team Contributions
- **Muhammad Shafan:** Auth/session platform, RBAC/CSRF, privacy-preserving deletion (FR-6), P0 security hardening, architecture & threat model.
- **Abdul Hadi:** FR-4 subgroup metrics, FR-5 liveness cues & T3/T4 scenarios, fixtures & evaluation suite.
- **Muhammad Harris Tabassum (MHarrisT):** Dataset & consent management (FR-1), embeddings/crypto storage (FR-2/FR-3), policy administration & sanitized report exports, CLI scripts, final docs.
- **Z-tech786:** Frontend UI, design system, High-DPI chart visualizers, and frontend-backend integration.
