# FaceTrust Auditor — Limitations and Ethics Statement

## 1. Intended Use & Scope Boundary
FaceTrust Auditor is a **local educational and security-evaluation laboratory** (Proposal 20, Class 2, Group 5). It is **not** intended for production deployment, live surveillance, law enforcement, or automated access-control decisions in the real world.

## 2. Consent & Privacy Model
- **Informed Consent (FR-1):** Every subject must have explicit `consent_given: true`, a valid `consent_date`, and a declared `purpose` (`evaluation`, `threshold_tuning`, or `bias_audit`).
- **Pseudonymization:** Subjects are identified only by opaque `subject_code`s and SHA-256 pseudonyms in reports. Real names, emails, and raw face images are never included in exported reports.
- **Right to Withdraw & Erasure (FR-6):** Withdrawing consent immediately blocks further ingestion/embedding (`CON-WITHDRAWN`). Administrators can execute privacy-preserving deletion (`POST /api/v1/deletion/subjects/{id}`), which shreds encrypted files on disk and purges database records while leaving a non-identifying cryptographic tombstone.

## 3. Demographic & Statistical Limitations
- **Self-Reported Subgroup Labels:** Demographic group labels are optional and self-reported (`undisclosed` by default). They are coarse categories and do not capture intersectional attributes.
- **Small-Sample Uncertainty:** Evaluation datasets in a lab setting are small. To prevent re-identification and misleading statistics, subgroups with fewer than 3 subjects are suppressed (`MIN_REPORTABLE_SUBJECTS = 3`).
- **Synthetic vs. Real Data:** Automated unit/integration tests use synthetic PNGs and fake embeddings where `dlib` is unavailable. Real-data accuracy metrics depend on the consented lab dataset.

## 4. Liveness / Presentation-Attack Detection Limitations
- **Heuristic Cues Only:** The FR-5 liveness module uses deterministic image-quality and frequency-domain heuristics (Laplacian blur variance, FFT moiré/halftone energy, specular glare ratio, and luminance bounds).
- **Not Certified PAD:** These cues are **not** equivalent to ISO/IEC 30107-3 certified Presentation Attack Detection (PAD) and can be bypassed by sophisticated 3D masks or high-resolution displays.

## 5. Security & Operational Assumptions
- Security guarantees rely on keeping `.env` (`SECRET_KEY`, `BIOMETRIC_ENCRYPTION_KEY`) confidential and outside version control.
- All state-changing actions require authenticated sessions, server-side RBAC, CSRF tokens, and confirmation payloads for high-impact operations.
