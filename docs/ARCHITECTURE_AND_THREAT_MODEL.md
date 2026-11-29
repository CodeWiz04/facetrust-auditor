# FaceTrust Auditor — Architecture and Threat Model

**Owner:** Backend security (Auth, Deletion, Security Hardening)
**Scope:** Proposal 20 — FaceTrust Auditor: Recognition Bias and Spoofing Lab (Class 2, Group 5)
**Status:** Handoff deliverable for **P2-3**. Diagrams and control descriptions reflect the code at handoff time; items still owned by other members (P1-1 real embeddings, P1-2 policy unification) are called out explicitly.

---

## 1. Architecture overview

The system is a local lab for consented face-data experiments. It is deliberately split into four layers so that security controls can be tested independently of the Python/OpenCV engines.

| Layer | Location | Responsibility |
|---|---|---|
| L1 — Client | `frontend/` | Browser UI. Keeps CSRF token in memory, sends `credentials: 'include'` and `X-CSRF-Token` on mutations. |
| L2 — HTTP API | `app/api/v1/*`, `app/api/deps.py`, `app/core/middleware.py` | Session cookies, RBAC, CSRF, rate limits, stable error codes, Pydantic validation. |
| L3 — Application services | `app/services/*`, `app/core/audit.py` | Consent checks, encryption, forensic deletion, evaluation orchestration, hash-chained audit. |
| L4 — Pure engines | `engine/` | Deterministic, framework-free rules for consent, validation, decisions, threshold/bias/liveness/deletion. |
| Storage | SQLite file + `STORAGE_DIR` | Relational state and encrypted `.enc` image/embedding material. |

```mermaid
flowchart TB
    subgraph Client["L1 - Browser (untrusted)"]
        UI[Frontend SPA]
    end

    subgraph TB1["TB-1: Browser / API boundary (HTTPS)"]
        MW[SecurityHeadersMiddleware + CORS allowlist]
        AUTH[Auth deps: session cookie, RBAC, CSRF]
        RL[Per-IP rate limits]
    end

    subgraph API["L2 - FastAPI app (app.main:app)"]
        R1["/auth, /users"]
        R2["/dataset"]
        R3["/evaluations, /thresholds, /subgroups, /liveness"]
        R4["/deletion"]
        R5["/audit, /policy, /reports, /health"]
    end

    subgraph TB2["TB-2: API / service boundary"]
        VAL["Pydantic schemas (strict, extra=forbid)"]
        AUDIT["Hash-chained audit.record()"]
    end

    subgraph SVC["L3 - Services + engines"]
        DS[dataset_service]
        ES[evaluation_service]
        DEL[deletion_service]
        ENG["engine/* (pure rules + Decision)"]
    end

    subgraph TB3["TB-3: Service / storage boundary"]
        CRYPTO["Fernet AES-128-CBC + HMAC-SHA256"]
        PATH["storage root containment check"]
    end

    subgraph STORE["Trusted storage"]
        DB[("SQLite: users, sessions, subjects,<br/>images, embeddings, runs, policy,<br/>audit_log")]
        FS[("Encrypted .enc files<br/>in STORAGE_DIR")]
    end

    UI -->|"HTTPS + cookies + X-CSRF-Token"| MW
    MW --> AUTH --> RL
    RL --> R1 & R2 & R3 & R4 & R5
    R1 & R2 & R3 & R4 & R5 --> VAL --> AUDIT
    AUDIT --> DS & ES & DEL
    DS & ES & DEL --> ENG
    DS & DEL --> CRYPTO --> PATH
    PATH --> FS
    DS & ES & DEL & AUDIT --> DB
```

### 1.1 Request lifecycle: high-impact deletion

```mermaid
sequenceDiagram
    actor Op as Admin operator
    participant UI as Browser
    participant API as /api/v1/deletion
    participant D as deps (session/RBAC/CSRF)
    participant S as deletion_service
    participant A as audit chain
    participant FS as Encrypted storage
    participant DB as SQLite

    Op->>UI: Confirm permanent deletion
    UI->>API: POST /subjects/{id} + cookie + X-CSRF-Token + {confirm:true}
    API->>D: get_current_user / require_roles_audited / require_csrf
    alt unauthenticated
        D-->>UI: 401 AUTH-SESSION-INVALID
    else wrong role
        D->>A: ACCESS_DENIED (actor_id set)
        D-->>UI: 403 AUTH-FORBIDDEN
    else missing/invalid CSRF
        D-->>UI: 403 AUTH-CSRF-INVALID
    end
    D->>API: Authorized admin
    API->>S: execute_privacy_deletion(request_data=payload, actor_id=...)
    alt confirm is not True or request_data missing
        S->>A: DELETION_FAILED (CFG-CONFIRMATION-REQUIRED)
        S-->>API: AppError 400
    else confirmed
        S->>FS: forensic_shred_file (random + zero + truncate + unlink)
        S->>DB: hard-delete embeddings, images, subject
        S->>A: SUBJECT_PERMANENTLY_DELETED (pseudonym + tombstone + Decision)
        S-->>API: DeletionReceipt
    end
    API-->>UI: 200 receipt or stable error_code
```

---

## 2. Trust boundaries

| ID | Boundary | What crosses it | Controls | Verification |
|---|---|---|---|---|
| TB-1 | Browser → API | HTTP requests, cookies, uploads | CORS allowlist, security headers, HttpOnly session cookie, non-HttpOnly CSRF cookie echoed in header, rate limits | `test_health_and_security_headers`, `test_login_rate_limit_returns_429_with_retry_after` |
| TB-2 | API → services | Validated DTOs and actor context | Strict Pydantic (`extra=forbid`, `confirm: True`), `require_roles_audited`, `actor_id` propagation into audit | `test_extra_fields_in_deletion_rejected`, `test_auditor_cannot_create_subject_and_denial_is_audited`, `test_dataset_audit_entries_always_record_non_null_actor_id` |
| TB-3 | Services → storage | Ciphertext, SQL, filesystem paths | Fernet encryption at rest, `resolve()` + `relative_to()` containment, parameterized SQLAlchemy queries | `test_ingest_image_stores_encrypted_at_rest`, `test_path_traversal_in_image_id_safe` |
| TB-4 | Config → process | Environment variables / `.env` | `Settings.validate_for_runtime()` rejects default secret, weak secret, missing key, published example keys, insecure cookies | `test_production_configuration_is_enforced`, `test_published_example_biometric_key_rejected_in_production` |
| TB-5 | Restart → state | SQLite file + audit chain | File-backed DB, `dispose_engine()` on lifespan shutdown, chain verification through `GET /api/v1/audit/verify` | `test_real_file_sqlite_restart_recovery_preserves_audit_chain` |

---

## 3. Threat model

Risk is expressed qualitatively as **High / Medium / Low** for this lab deployment. Every threat has a concrete mitigation and an automated test.

| ID | STRIDE | Threat | Risk | Mitigation (implementation) | Test evidence |
|---|---|---|---|---|---|
| T-01 | Spoofing | Stolen or guessed session cookie used to call privileged endpoints | High | Server-side `UserSession` rows keyed by SHA-256 token hash, expiry + idle timeout, revocation, Bearer fallback only for CLI | `test_unauthenticated_deletion_rejected`, `test_dataset_requests_require_authentication` |
| T-02 | Spoofing | Cross-site request forged from another origin | High | `X-CSRF-Token` compared (constant time) to the per-session `csrf_hash`; CORS allowlist; `SameSite=lax`, `Secure` in production | `test_missing_csrf_rejected`, `test_dataset_mutation_requires_csrf` |
| T-03 | Tampering | Analyst/auditor escalates to admin and permanently deletes biometrics | High | `require_roles_audited("deletion.execute", admin)` and dataset role gates; denied attempts are written to `ACCESS_DENIED` with `actor_id` | `test_auditor_cannot_delete_and_denial_audited`, `test_auditor_cannot_create_subject_and_denial_is_audited`, `test_auditor_cannot_access_evaluations_threshold_and_denial_is_audited` |
| T-04 | Tampering | Unconfirmed or default-confirm deletion destroys data | High | `request_data` is mandatory; service checks `request_data.confirm is True` before any file/row deletion and raises `CFG-CONFIRMATION-REQUIRED`; API schema also enforces `confirm: True` with `extra=forbid` | `test_service_requires_request_data_argument`, `test_service_rejects_unconfirmed_request_with_stable_code`, `test_unconfirmed_deletion_rejected` |
| T-05 | Tampering | Audit log edited to hide a denied action | High | Append-only rows with `seq`, `prev_hash`, `entry_hash`; `verify_chain()` recomputes the whole chain; `/api/v1/audit/verify` is admin/auditor only | `test_real_file_sqlite_restart_recovery_preserves_audit_chain`, `test_get_receipt_and_verify_tombstone` |
| T-06 | Repudiation | Action performed but no attributable actor recorded | Medium | Every mutation passes `actor_id`, `actor_role`, `ip` from the authenticated session into `audit.record()`; tests assert non-null `actor_id` | `test_dataset_audit_entries_always_record_non_null_actor_id`, `test_successful_dataset_mutation_audit_has_non_null_actor_id`, `test_service_rejects_unconfirmed_request_with_stable_code` |
| T-07 | Information disclosure | Published Fernet key from `.env.example` used in production | High | `.env.example` ships an empty key; `PUBLISHED_EXAMPLE_KEYS` denylist is checked in `validate_for_runtime()` at startup | `test_published_example_biometric_key_rejected_in_production`, `verify_backend_security.py` static check |
| T-08 | Information disclosure | Raw face images or embeddings readable from disk / DB | High | Fernet AES-128-CBC + HMAC-SHA256 for files and embeddings; EXIF stripped; storage path containment enforced | `test_ingest_image_stores_encrypted_at_rest`, `test_path_traversal_in_image_id_safe` |
| T-09 | Information disclosure | Stack traces, SQL, or PII returned on malformed input | Medium | Central exception handlers map `AppError`/`EngineError`/validation to stable `error_code`s; deletion receipts contain only pseudonym hashes | `test_unhandled_exceptions_never_leak_details`, `test_engine_errors_keep_code_but_hide_detail`, `test_admin_executes_confirmed_deletion` |
| T-10 | Denial of service | Brute-force login, registration flood, deletion/upload flood | Medium | Per-IP/login/register and per-identity action rate limits, account lockout, bcrypt with bounded rounds, upload size check | `test_login_rate_limit_returns_429_with_retry_after`, `test_account_locks_after_repeated_failures`, `test_rate_limit_on_deletion`, `test_oversized_file_upload_rejected` |
| T-11 | Elevation of privilege / injection | SQL injection or path traversal via subject IDs | Medium | SQLAlchemy parameterized queries; UUID/code lookups; encoded hostile IDs return 404/400 safely | `test_sql_injection_in_subject_id_safe`, `test_path_traversal_in_image_id_safe` |
| T-12 | Loss of integrity across restart | In-memory-only state or broken hash chain after service restart | Medium | Real file-backed SQLite DB, `dispose_engine()` in lifespan shutdown, chain and subject re-read after a second `TestClient` startup | `test_real_file_sqlite_restart_recovery_preserves_audit_chain`, `test_restart_recovery_subjects_persist` |

> **Out of scope / accepted lab risks:** single-process rate limiting (not shared across workers), local filesystem trust, and the synthetic embedding vector used until **P1-1** replaces it with `dlib-resnet-128d`. The dual presence of `SystemPolicy` and `PolicyVersion` tables is likewise transitional until **P1-2** unifies the policy store.

---

## 4. Data model

| Table | Key columns | Purpose | PII / secret handling |
|---|---|---|---|
| `users` | `id`, `email`, `password_hash`, `role` (`admin`/`analyst`/`auditor`), `is_active`, `failed_login_count`, `locked_until` | Accounts and RBAC | Email is operator identity; passwords are bcrypt hashes only |
| `user_sessions` | `id`, `user_id`, `token_hash`, `csrf_hash`, `expires_at`, `revoked_at`, `last_seen_at` | Server-side sessions | Only SHA-256 hashes of token and CSRF token are stored |
| `subjects` | `id` (UUID), `subject_code` (pseudonym), `consent_status`, `consent_date`, `purpose`, `group` | Consented volunteers | Pseudonymous code; signed consent forms stay offline |
| `subject_images` | `id`, `subject_id`, `storage_path`, `input_hash`, `clean_hash`, `width`, `height`, `detected_type` | Encrypted image metadata | No raw pixels; EXIF stripped before encryption |
| `biometric_embeddings` | `id`, `image_id`, `subject_id`, `model_name`, `model_version`, `encrypted_embedding`, `vector_dim` | Derived vectors | Fernet ciphertext only |
| `evaluation_runs` | `id`, `run_type`, `model_name`, `model_version`, `config_hash`, `operating_threshold`, `summary_metrics_json`, `created_by` | Evaluation provenance | PII-free aggregates |
| `evaluation_results` | `id`, `run_id`, `category`, `item_key`, `metrics_json`, `decision_json` | Granular experiment data | Keyed by hashes/group labels, never names |
| `system_policies` / `policy_versions` | `config_version`/`version`, `config_hash`, `config_json`, `changes_json`, `applied_by`/`created_by` | Tunable thresholds and limits | Hash-committed; changes are audited (P1-2 will consolidate) |
| `audit_log` | `seq`, `event`, `actor_id`, `actor_role`, `ip`, `payload_json`, `prev_hash`, `entry_hash`, `created_at` | Append-only tamper-evident trail | Secret-looking keys are redacted; deletion events carry only pseudonym hashes |

### 4.1 Decision schema

Produced by `engine/decision.py::Decision` and embedded in evaluation responses and deletion receipts. Every decision is explainable: a rejected/flagged decision must name at least one rule and give at least one reason.

```json
{
  "decision_id": "uuid",
  "stage": "consent|embedding|threshold|subgroup|liveness|deletion",
  "status": "completed|rejected|flagged",
  "outcome": "verified_deleted|confirmation_required|...",
  "score": 0.0,
  "threshold": 1.0,
  "severity": "info|low|medium|high|critical",
  "confidence": 1.0,
  "rules_fired": ["DEL-CONFIRMED-SHRED", "DEL-TOMBSTONE-VERIFIED"],
  "reasons": ["Operator provided required cryptographic confirmation.", "..."],
  "model": "n/a",
  "model_version": "n/a",
  "engine_version": "fr-engine-<version>",
  "config_hash": "<sha256 of active policy>",
  "input_ref": "pseudonym:<sha256(subject_code)>",
  "latency_ms": 1.23,
  "created_at": "2026-11-29T...+00:00"
}
```

### 4.2 Audit entry schema

`app/core/audit.py::record()` serialises a canonical, sanitised JSON payload and chains it:

```text
entry_hash = SHA256(canonical_json({
    prev_hash, seq, event, actor_id, actor_role, ip,
    payload, created_at
}))
```

```json
{
  "seq": 42,
  "event": "SUBJECT_PERMANENTLY_DELETED",
  "actor_id": "<user uuid - never null for authenticated mutations>",
  "actor_role": "admin",
  "ip": "127.0.0.1",
  "payload": {
    "subject_hash": "<sha256 pseudonym>",
    "tombstone_hash": "<sha256 of erasure parameters>",
    "images_shredded": 2,
    "embeddings_destroyed": 2,
    "status": "verified_deleted",
    "decision_id": "<uuid>",
    "rules_fired": ["DEL-CONFIRMED-SHRED", "..."],
    "reasons": ["..."],
    "deleted_at": "2026-11-29T...+00:00"
  },
  "prev_hash": "<previous entry_hash or 64 zeroes>",
  "entry_hash": "<this entry's SHA-256>",
  "created_at": "2026-11-29T...+00:00"
}
```

`GET /api/v1/audit/verify` returns `{chain_ok, entries, broken_at, reason, head_hash}`. A `chain_ok: false` response means an entry was modified, deleted, or reordered.

---

## 5. Secret and key management

1. `.env.example` contains `BIOMETRIC_ENCRYPTION_KEY=` with no value. Developers generate a key with `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`.
2. `PUBLISHED_EXAMPLE_KEYS` in `app/core/config.py` denylists every key that was ever published; `validate_for_runtime()` rejects it in production and `insecure_defaults_in_use` flags it in development.
3. `cryptography` is pinned in `requirements.txt` so the Fernet primitive is reproducible across machines.
4. `endpoint-check-v2.csv` must not be tracked (it is also covered by `.gitignore`).
5. Deletion tombstones intentionally retain **zero PII** — only pseudonym hashes and counts.

---

## 6. Verification

From the repository root, after placing all files from this handoff:

```bash
python verify_backend_security.py --with-tests
```

The script checks every P0-2 / P0-3 / P0-5 / P0-6 / P1-5 / P2-3 requirement statically, then runs the targeted pytest set. For a requirement-by-requirement checklist that also runs directly on the handoff package, use `backend_security__check_requirements.py`. See `backend_security__README.md` in this package for exact file destinations and Git cleanup commands.
