# FaceTrust Auditor — User Guide (Analyst & Auditor)

This guide covers normal day-to-day workflows for **Analysts** (running evaluations and managing consented datasets) and **Auditors** (read-only review of results, audit logs, and sanitized reports). For administrative tasks (user management, policy tuning, key rotation, and deletion), see [ADMIN_GUIDE.md](ADMIN_GUIDE.md).

---

## 1. Signing In
1. Start the backend (`uvicorn app.main:app --host 127.0.0.1 --port 8000`) and frontend (`cd frontend && npm run dev -- --host 127.0.0.1 --port 5173`).
2. Open `http://127.0.0.1:5173` in your browser.
3. Sign in with your assigned **email** and **password**. Session cookies (`HttpOnly`) and an in-memory CSRF token are established automatically.

---

## 2. Analyst Workflows

### 2.1 Consented Dataset Management (FR-1 & FR-2)
1. Navigate to **Dataset** and click **Register Subject**.
2. Enter a pseudonymous `subject_code` (never a real name), `consent_date`, `purpose` (`evaluation`, `threshold_tuning`, or `bias_audit`), and optional self-reported `group`.
3. Upload face images (`PNG`/`JPEG`, ≤ 5 MB, ≥ 100×100 px). The server strips metadata, encrypts the image at rest, and extracts a 128-d `dlib-resnet-128d` embedding (or marks `pending_backend_unavailable` if the face backend is not installed).
4. If a subject withdraws consent, click **Withdraw Consent** and provide an optional reason. Subsequent uploads or embeddings for that subject are blocked (`CON-WITHDRAWN`).

### 2.2 Threshold Tuning (FR-3)
1. Navigate to **Threshold Tuning**, select `model_name` (default `dlib-resnet-128d`), and run **Evaluate**.
2. Review the **ROC/DET curve**, **FAR**, **FRR**, **EER**, and **decision latency** (`latency_ms`).
3. Compare runs in **History** and export sanitized evidence (`JSON` or `CSV`).

### 2.3 Demographic Subgroup Bias Audit (FR-4)
1. Navigate to **Subgroup Audit** and run an audit against enrolled subjects.
2. Inspect per-group **FAR/FRR** and disparity metrics. Groups with fewer than 3 subjects are automatically suppressed (`suppressed: true`) to prevent re-identification.

### 2.4 Presentation-Attack / Liveness Check (FR-5)
1. Navigate to **Liveness Check** and upload a probe image.
2. Review the explainable decision: `status` (`completed` or `flagged`), `rules_fired` (`LIV-BLURRY`, `LIV-SCREEN-MOIRE`, `LIV-GLARE-DETECTED`, `LIV-TOO-DARK`, `LIV-TOO-BRIGHT`), and `reasons` with measured values.

---

## 3. Auditor Workflows (Read-Only)
1. **Review Runs & History:** View all threshold, subgroup, and liveness runs without modifying data.
2. **Verify Audit Chain:** Navigate to **Audit** (or call `GET /api/v1/audit/verify`) to confirm `chain_ok: true`.
3. **Export Sanitized Reports:** Download PII-free `JSON` or `CSV` evidence reports from **Reports** (`/api/v1/reports/json`, `/api/v1/reports/csv`).
4. Attempting any write action (creating subjects, running evaluations, changing policy) returns `403 Forbidden` and logs an `ACCESS_DENIED` audit event.
