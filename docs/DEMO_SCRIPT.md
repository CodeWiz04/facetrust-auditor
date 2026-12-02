# FaceTrust Auditor — Reproducible Demo Script (10–15 Minutes)

This walkthrough demonstrates the complete end-to-end security workflow required by Proposal 20.

---

## Prerequisites (Before Recording / Presenting)
1. Backend running: `python -m uvicorn app.main:app --host 127.0.0.1 --port 8000`
2. Frontend running: `cd frontend && npm run dev -- --host 127.0.0.1 --port 5173`
3. Browser open at `http://127.0.0.1:5173` with DevTools → Network tab ready.

---

## Step-by-Step Walkthrough

### 1. Operator Sign-In & Dataset Onboarding (FR-1, FR-2) — *2 min*
- Sign in as an **Analyst** (or **Admin**).
- Register a consented subject (`sub_demo_01`, `consent_given: true`, `purpose: evaluation`, `group: group_a`).
- Upload a valid face/sample image → show `201 Created`, server-assigned ID, and encrypted storage.

### 2. Normal Sample vs. Suspicious Variant (FR-5 Liveness) — *3 min*
- Submit a **normal** sample to **Liveness Check** (`POST /api/v1/liveness/check`).
  - **Expected:** `status: "completed"`, `rules_fired: []`, no unjustified warnings.
- Submit a **dark / blurry / printed** adverse sample.
  - **Expected:** `status: "flagged"`, specific rules fired (e.g., `LIV-TOO-DARK`, `LIV-BLURRY`, `LIV-SCREEN-MOIRE`) with measured values in `reasons`.

### 3. History Comparison & Sanitized Report Export — *2 min*
- Open **Evaluation History** and compare both runs side by side.
- Export a sanitized report (`GET /api/v1/reports/json` or `/api/v1/evaluations/{run_id}/export?format=json`).
- Point out: **no PII**, opaque pseudonyms, and deterministic `report_integrity_hash`.

### 4. Admin Policy Change & Traceability (FR-3) — *3 min*
- Sign in as **Admin** and open **Policy**.
- Change one permitted tunable (e.g., `liveness.blur_min` or `match_threshold`) with `confirm: true` and a `reason`.
- Re-run the evaluation → show the updated `config_hash` and `policy_version` in the new result.
- Open **Audit Log** (`GET /api/v1/audit/events`) and run **Verify Chain** (`GET /api/v1/audit/verify` → `chain_ok: true`) to prove both the `CONFIG_CHANGED` event and new evaluation are traceable.

### 5. Consent Withdrawal & Privacy-Preserving Deletion (FR-6, T6) — *2 min*
- Withdraw consent for `sub_demo_01` → attempt to upload another image → show `CON-WITHDRAWN` rejection.
- Execute deletion (`POST /api/v1/deletion/subjects/{id}` with `confirm: true`) → show cryptographic tombstone receipt.

### 6. Unauthorized Access Denial (T-final) — *1 min*
- Sign in as **Auditor** (read-only) and attempt a write/admin action (e.g., `PATCH /api/v1/policy` or creating a subject).
- **Expected:** Generic `403 Forbidden` denial without leaking protected records, and an `ACCESS_DENIED` event recorded in the audit log.
