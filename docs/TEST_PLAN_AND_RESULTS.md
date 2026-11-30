# FaceTrust Auditor: Test Plan and Results

Every number in this document comes from three runs on the same machine and
commit (see [Environment](#2-environment)):

1. `python scripts/run_evaluation_suite.py` → `docs/evidence/results.json`, `results.csv`, `roc_t2.csv`
2. `python -m pytest -q`
3. `python -m pytest --cov=engine --cov=app --cov-report=term-missing --cov-report=json:docs/evidence/coverage.json`

Nothing here was estimated or hand-written. Anything that was not measured is
marked **TODO: needs real dataset**.

> **All biometric metrics below are from synthetic data.** The embeddings are
> random identity vectors plus noise, and the liveness images are generated
> pixel patterns. They show that the pipeline computes, gates and records the
> metrics correctly. They do **not** describe how well any real face model
> performs.

---

## 1. Test strategy

| Level | What it covers | How it runs | Evidence |
|---|---|---|---|
| **Engine unit tests** | Pure functions in `engine/`: consent gate, image validation, embedding crypto, threshold maths (FAR/FRR, Wilson 95% CI, EER, ROC), subgroup metrics, liveness cues, deletion decisions, policy validation | `pytest`, no database or HTTP | `tests/test_step*.py`, `test_threshold_engine.py`, `test_subgroup_engine.py`, `test_liveness*.py`, `test_deletion_engine.py`, `test_crypto.py`, `test_shredder.py` |
| **API tests through the full app** | Every router via `fastapi.testclient.TestClient(app)`: authentication, CSRF, RBAC with audited denials, validation errors without stack traces, rate limits, persistence | `pytest` with an isolated SQLite database per test (`tests/conftest.py`) | `test_backend_*.py`, `test_*_api.py`, `test_final_adversarial.py`, `test_policy_reports.py`, `test_routes_mounted.py` |
| **End-to-end evaluation suite** | Test cases T1–T6 and T-final, run against services and HTTP. Writes machine-readable evidence with decision IDs, run IDs and config hashes | `scripts/run_evaluation_suite.py` on a temporary file-based SQLite database and temporary storage directory | `docs/evidence/results.json`, `results.csv`, `roc_t2.csv` |

Rules that apply at every level:

- **Fail closed.** Each case states an expected result before it runs. A case
  passes only when the actual status, outcome and named rules match.
- **No fabrication.** A case that cannot run is recorded as `SKIPPED` with a
  reason. No placeholder numbers are written.
- **Privacy.** Evidence files contain only hashes, IDs, rule codes and numeric
  metrics. They contain no image bytes, names or raw embeddings.

## 2. Environment

| Item | Value |
|---|---|
| Python | 3.14.4 (project `.venv`) |
| OS | Ubuntu 26.04.1 LTS, Linux 7.0.0-44-generic x86_64 |
| Commit | `d814a5c` (branch `docs/p2-deliverables`); the suite, seed script and evidence files measured here are those in this commit |
| Date | 2026-11-30; suite `generated_at` = `2026-11-30T12:52:04Z` |
| Database | temporary SQLite file (`facetrust_evaluation_suite.sqlite3` in the system temp directory); per-test SQLite for pytest |
| Face backend | `dlib` / `face_recognition` **not installed** (see [Limitations](#8-known-limitations-of-the-evidence)) |

## 3. Results per test case

The evidence column gives the `case_id` in `docs/evidence/results.csv` and the
pytest tests that check the same behaviour.

### T1: Threshold tuning (FR-3)

Input: 96 synthetic consented subjects × 5 embeddings (480 embeddings), model
`synthetic-demo-128d`, noise 0.45, seeded with `scripts/seed_threshold_demo.py`
logic. Target FAR = 0.01. This gives 960 genuine pairs and 114,000 impostor
pairs (not sampled).

| Case | Input | Expected | Actual | Evidence | Result |
|---|---|---|---|---|---|
| FR3-T1-01 | default policy, threshold 0.5 | `target_met=true`; recommended FAR ≤ target; no `THR-ACTIVE-FAR-EXCEEDS-TARGET`; FAR/FRR with 95% CI | `completed`, `rules_fired=[]`, `target_met=true`. Active (0.5): FAR 0.0 [0.0, 0.000034], FRR 0.0 [0.0, 0.003986]. Recommended (0.4681): FAR 0.0 [0.0, 0.000034], FRR 0.0 [0.0, 0.003986] | `FR3-T1-01`; `test_threshold_engine.py::test_t1_*`, `test_threshold_api.py::test_evaluate_returns_explainable_evidence` | **PASS** |
| FR3-T1-02 | policy `match_threshold=0.05` | `THR-ACTIVE-FAR-EXCEEDS-TARGET`; active FAR > target | `flagged`, `rules_fired=[THR-ACTIVE-FAR-EXCEEDS-TARGET]`. Active (0.05): FAR 0.281781 [0.279177, 0.2844] (32,123 of 114,000 impostor pairs accepted), FRR 0.0 | `FR3-T1-02`; `test_threshold_engine.py::test_t1_evaluation_flags_insecure_active_threshold` | **PASS** |

### T2: ROC curve and EER (FR-3)

| Case | Input | Expected | Actual | Evidence | Result |
|---|---|---|---|---|---|
| FR3-T2-01 | `roc_curve` of the FR3-T1-01 run, 50 steps | 50 points; thresholds increasing; FAR non-increasing; FRR non-decreasing; TPR = 1 − FRR; EER in [0, 1] at a threshold inside the curve | 50 points over thresholds −0.35…0.92; all 7 checks true; EER 0.0 at threshold 0.7318 | `FR3-T2-01`, `roc_t2.csv`; `test_threshold_engine.py::test_t2_curve_is_monotonic_and_has_requested_steps`, `test_t2_eer_is_where_far_meets_frr`, `test_t2_perfect_separation_has_zero_eer` | **PASS** |

### T3: Lighting variation (FR-5)

| Case | Input | Expected | Actual | Evidence | Result |
|---|---|---|---|---|---|
| FR5-T3-01 | `live_normal.png`, default policy | `completed`, `GENUINE_LIVE_SAMPLE`, no rules | as expected, score 1.0 | `FR5-T3-01`; `test_liveness_scenarios.py::test_t3_normal_lighting_control_is_explainable` | **PASS** |
| FR5-T3-02 | `t3_dim.png`, `votes_required=1` | `flagged`, `LIGHTING_VARIATION_DETECTED`, `LIV-TOO-DARK` | as expected; brightness 44.44 (< 60.0), score 0.75 | `FR5-T3-02`; `test_t3_dim_lighting_is_flagged_with_tuned_policy` | **PASS** |
| FR5-T3-03 | `t3_harsh.png`, `votes_required=1` | `flagged`, `LIGHTING_VARIATION_DETECTED`, `LIV-TOO-BRIGHT` | as expected; brightness 220.44 (> 200.0), score 0.75 | `FR5-T3-03`; `test_t3_harsh_lighting_is_flagged_with_tuned_policy` | **PASS** |

### T4: Printed and screen replay (FR-5)

| Case | Input | Expected | Actual | Evidence | Result |
|---|---|---|---|---|---|
| FR5-T4-01 | `t4_printed.png`, default policy | `flagged`, `PRESENTATION_ATTACK_DETECTED`, includes `LIV-BLURRY` | `LIV-BLURRY` + `LIV-TOO-DARK`; blur variance 0.22 (< 100.0), score 0.5 | `FR5-T4-01`; `test_t4_printed_image_is_flagged_as_presentation_attack` | **PASS** |
| FR5-T4-02 | `t4_screen_replay.png`, `hf_max=0.6743`, `glare_max=0.01` | `flagged`, `PRESENTATION_ATTACK_DETECTED`, `LIV-SCREEN-MOIRE` + `LIV-GLARE-DETECTED` | as expected; HF ratio 0.7243, glare 0.04302, score 0.5 | `FR5-T4-02`; `test_t4_screen_replay_is_flagged_with_tuned_frequency_policy`, `test_t4_threshold_change_is_policy_driven` | **PASS** |

### T5: Subgroup metrics (FR-4)

| Case | Input | Expected | Actual | Evidence | Result |
|---|---|---|---|---|---|
| FR4-T5-01 | 70 synthetic consented subjects in 2 groups × 3 embeddings, model `synthetic-fixture-64d`, threshold 0.5 (policy) | `completed`, no disparity rule | `completed`, `rules_fired=[]`, max FRR gap 0.0, max FAR gap 0.0 | `FR4-T5-01`; `test_subgroup_engine.py::test_t5_balanced_groups_complete_without_disparity`, `test_subgroup_api.py::test_t5_balanced_groups_complete`, `test_t5_disparity_is_flagged_with_named_rule` | **PASS** |
| FR4-T5-REAL | consented `dlib-resnet-128d` embeddings | per-group FAR/FRR on real data | **SKIPPED**: needs consented real dataset | `FR4-T5-REAL` | SKIPPED |
| FR3-T1-REAL | consented `dlib-resnet-128d` embeddings | FAR/FRR with 95% CI on real data | **SKIPPED**: needs consented real dataset | `FR3-T1-REAL` | SKIPPED |

### T6: Consent withdrawal and privacy deletion (FR-1, FR-6)

| Case | Input | Expected | Actual | Evidence | Result |
|---|---|---|---|---|---|
| FR6-T6-01 | Subject `T6-WITHDRAW-001`: 1 stored synthetic image (`live_normal.png`) + 5 synthetic embeddings; consent withdrawn; deleted with `confirm=true` | upload after withdrawal → `CON-WITHDRAWN`; subject excluded from threshold evaluation; receipt verifies; 0 images and 0 embeddings remain | upload → `CON-WITHDRAWN`. Threshold evaluation subjects 97 → 96. Receipt `verified_deleted`: 6 images shredded, 6 embeddings destroyed; tombstone verified (audit seq 23). Remaining: 0 subjects, 0 images, 0 embeddings; stored file removed. Rules: `DEL-CONFIRMED-SHRED`, `DEL-IMAGES-PURGED`, `DEL-EMBEDDINGS-PURGED`, `DEL-TOMBSTONE-VERIFIED` | `FR6-T6-01`; `test_dataset_api.py::test_api_withdraw_consent_blocks_future_uploads`, `test_threshold_api.py::test_withdrawn_or_wrong_purpose_subjects_are_excluded`, `test_deletion_api.py::test_admin_executes_confirmed_deletion`, `test_get_receipt_and_verify_tombstone` | **PASS** |

### T-final: Security and reliability over HTTP

Input: `TestClient(app.main.app)` on a temporary file-based SQLite database and
a temporary storage directory. Admin and analyst accounts are created inside
that temporary database.

| Check | Expected | Actual | Related pytest | Result |
|---|---|---|---|---|
| Unauthenticated `GET /dataset/subjects` | 401 | 401 `AUTH-SESSION-INVALID` | `test_dataset_api.py::test_dataset_requests_require_authentication` | PASS |
| First registered user | admin | admin | `test_backend_auth.py::test_first_user_becomes_admin_and_second_is_analyst` | PASS |
| `POST /dataset/subjects` without CSRF header | 403 `AUTH-CSRF-INVALID` | 403 `AUTH-CSRF-INVALID` | `test_backend_csrf_rbac.py::test_mutating_route_requires_csrf_header` | PASS |
| Analyst `PATCH /threshold/policy` | 403 `AUTH-FORBIDDEN` | 403 `AUTH-FORBIDDEN` | `test_threshold_api.py::test_analyst_can_run_but_not_change_policy` | PASS |
| `ACCESS_DENIED` audit row for that analyst | ≥ 1 | 1 | `test_threshold_api.py::test_auditor_forbidden_to_run_or_change_and_attempt_is_audited` | PASS |
| Malformed JSON body | 422 `VALIDATION-FAILED`, no stack trace | 422 `VALIDATION-FAILED`, no trace | `test_final_adversarial.py::test_malformed_json_body_stable_error` | PASS |
| Upload > 5,000,000 bytes | `FILE-TOO-LARGE` | 400 `FILE-TOO-LARGE` | `test_final_adversarial.py::test_oversized_file_upload_rejected` | PASS |
| Policy change `match_threshold=0.6` | `changed=true` | `changed=true` | `test_threshold_api.py::test_repeated_policy_change_is_idempotent_and_stale_version_conflicts` | PASS |
| Same change repeated | `changed=false`, same version | `changed=false`, version unchanged | same as above | PASS |
| Restart: policy persists | version 10, threshold 0.6 | version 10, threshold 0.6 | `test_threshold_api.py::test_policy_survives_restart_and_tampering_is_detected` | PASS |
| Restart: subject persists | 200 `TFINAL-001` | 200 `TFINAL-001` | `test_final_adversarial.py::test_real_file_sqlite_restart_recovery_preserves_audit_chain` | PASS |
| Restart: `/audit/verify` | `chain_ok=true` | `chain_ok=true` (30 entries) | same as above | PASS |

Case `TFINAL-01` in `results.csv`: **PASS** (12/12 checks).

### Evaluation suite totals

| Total cases | Passed | Failed | Skipped | Audit chain after run |
|---|---|---|---|---|
| 13 | 11 | 0 | 2 (real-data cases) | `chain_ok=true`, 30 entries |

## 4. Automated test totals and coverage

| Metric | Value |
|---|---|
| Tests collected | 459 |
| Passed | 458 |
| Failed | 0 |
| Skipped | 1 (`tests/test_step3_embeddings.py:167`: `face_recognition` not installed) |
| Pass rate | 100% of executed tests (458/458); 99.8% of collected tests (458/459) |
| Runtime | 19.55 s (`pytest -q`); 22.37 s with coverage |

| Package | Statements | Covered | Missed | Coverage |
|---|---|---|---|---|
| `engine` | 1,225 | 1,161 | 64 | **94.78%** |
| `app` | 2,723 | 2,568 | 155 | **94.31%** |
| **Overall** | 3,948 | 3,729 | 219 | **94.45%** |

Lowest-covered modules: `engine/face_backends.py` 52.0% (the dlib path cannot
run without dlib), `app/services/deletion_service.py` 83.5%,
`app/services/report_service.py` 84.4%, `app/core/security.py` 84.8%. The full
per-file report is in `docs/evidence/coverage.json`.

## 5. Measured metrics

### 5.1 FAR / FRR / EER (synthetic data only)

| Operating point | Threshold | FAR [95% CI] | FRR [95% CI] |
|---|---|---|---|
| Active policy (T1-01) | 0.5 | 0.0 [0.0, 0.000034] | 0.0 [0.0, 0.003986] |
| Recommended (T1-01) | 0.4681 | 0.0 [0.0, 0.000034] | 0.0 [0.0, 0.003986] |
| Permissive policy (T1-02) | 0.05 | 0.281781 [0.279177, 0.2844] | 0.0 [0.0, 0.003986] |

EER = 0.0 at threshold 0.7318, d′ = 12.8431, 960 genuine pairs and 114,000
impostor pairs. The synthetic classes are fully separable, so a zero EER is
expected here and says nothing about real faces.

**Real-data FAR / FRR / EER: TODO: needs real dataset.**

### 5.2 Per-group FRR / FAR (T5, synthetic data only)

Threshold 0.5 (policy), target FAR 0.01.

| Group | Subjects | Embeddings | Genuine pairs | Impostor pairs | FRR [95% CI] | FAR [95% CI] | Cross-group FAR [95% CI] | d′ |
|---|---|---|---|---|---|---|---|---|
| group_a | 35 | 105 | 105 | 5,355 | 0.0 [0.0, 0.035295] | 0.0 [0.0, 0.000717] | 0.0 [0.0, 0.000348] | 9.581 |
| group_b | 35 | 105 | 105 | 5,355 | 0.0 [0.0, 0.035295] | 0.0 [0.0, 0.000717] | 0.0 [0.0, 0.000348] | 10.2693 |

Max FRR gap 0.0 and max FAR gap 0.0; no disparity rule fired.
**Real-data per-group metrics: TODO: needs real dataset.**

### 5.3 Liveness rules per scenario (synthetic fixtures)

| Scenario | Rules fired | Blur variance | HF ratio | Glare ratio | Brightness | Score |
|---|---|---|---|---|---|---|
| Normal lighting (T3-01) | none | 554.24 | 0.6116 | 0.0 | 143.06 | 1.0 |
| Dim (T3-02) | `LIV-TOO-DARK` | 253.35 | 0.7421 | 0.0 | 44.44 | 0.75 |
| Harsh (T3-03) | `LIV-TOO-BRIGHT` | 250.57 | 0.6062 | 0.0 | 220.44 | 0.75 |
| Printed (T4-01) | `LIV-BLURRY`, `LIV-TOO-DARK` | 0.22 | 0.1819 | 0.0 | 48.29 | 0.5 |
| Screen replay (T4-02) | `LIV-SCREEN-MOIRE`, `LIV-GLARE-DETECTED` | 5763.72 | 0.7243 | 0.04302 | 116.56 | 0.5 |

**Liveness on consented real photos (normal / dim / harsh / print_attack /
screen_attack): TODO: needs real dataset.**

### 5.4 Decision latency

These are the engine's `Decision.latency_ms` values for the 8 decision cases
(FR4-T5-01, the five FR-5 cases, FR3-T1-01 and FR3-T1-02) in a single run on
the machine above:

| n | Min | Median | Max |
|---|---|---|---|
| 8 | 2.01 ms | 3.015 ms | 39.846 ms |

The slowest decision was the threshold evaluation over 114,000 impostor pairs
(FR3-T1-02, 39.846 ms). Whole-flow wall-clock times: T6 249.205 ms, T-final
263.397 ms (including a simulated restart). These come from one run, not a
load test. **Latency under concurrent load: not measured.**

## 6. Traceability matrix

| Requirement | Test cases | Automated tests | Evidence files |
|---|---|---|---|
| **FR-1** Dataset and consent management | T6, T-final | `test_step2_consent.py`, `test_step2_images.py`, `test_dataset_api.py`, `test_dataset_service.py`, `test_fixtures_tools.py` | `results.csv` (`FR6-T6-01`, `TFINAL-01`) |
| **FR-2** Embedding pipeline (face embedding extraction with model name/version) | — (no evaluation-suite case; dlib not installed) | `test_step3_embeddings.py` (engine, e.g. `test_one_face_completes_with_unit_vector_and_full_evidence`, `test_no_face_is_rejected_with_named_rule`, `test_multiple_faces_rejected_and_count_reported`); `test_embedding_service.py` (service, e.g. `test_real_backend_vector_is_used`, `test_missing_backend_uses_explicit_pixel_descriptor`); embedding endpoint tests `test_embedding_service.py::test_embedding_endpoint_requires_authentication`, `test_embedding_endpoint_requires_csrf`, `test_withdrawn_subject_cannot_be_embedded`, `test_embed_endpoint_writes_created_and_rejected_audit_events` | `EMBEDDING_CREATED` / `EMBEDDING_REJECTED` audit events (asserted in `test_embed_endpoint_writes_created_and_rejected_audit_events`), `coverage.json` |
| **FR-3** Threshold tuning | T1, T2 | `test_threshold_engine.py`, `test_threshold_api.py` | `results.csv` (`FR3-T1-01`, `FR3-T1-02`, `FR3-T2-01`), `roc_t2.csv` |
| **FR-4** Subgroup metrics / bias audit | T5 | `test_subgroup_engine.py`, `test_subgroup_api.py` | `results.csv` (`FR4-T5-01`; `FR4-T5-REAL` skipped) |
| **FR-5** Basic liveness cues | T3, T4 | `test_liveness.py`, `test_liveness_api.py`, `test_liveness_scenarios.py` | `results.csv` (`FR5-T3-*`, `FR5-T4-*`) |
| **FR-6** Privacy-preserving deletion | T6 | `test_deletion.py`, `test_deletion_api.py`, `test_deletion_engine.py`, `test_shredder.py` | `results.csv` (`FR6-T6-01`) |
| **NFR** Security: authentication, CSRF, RBAC, audited denials | T-final | `test_backend_auth.py`, `test_backend_csrf_rbac.py`, `test_*_api.py` (denial tests) | `results.csv` (`TFINAL-01`) |
| **NFR** Robust input handling (validation, size limits, no stack traces) | T-final | `test_final_adversarial.py`, `test_backend_hardening.py`, `test_step2_images.py` | `results.csv` (`TFINAL-01`) |
| **NFR** Encryption at rest (images, embeddings) | T6 (encrypted image stored, then shredded) | `test_step3_crypto.py`, `test_crypto.py` | `results.json` (`FR6-T6-01`), `coverage.json` |
| **NFR** Integrity and accountability (hash-chained audit log) | T-final, all cases | `test_backend_audit.py`, `test_policy_reports.py` | `results.json` (`summary.audit_chain_ok`) |
| **NFR** Reliability: persistence across restart | T-final | `test_final_adversarial.py::test_real_file_sqlite_restart_recovery_preserves_audit_chain`, `test_threshold_api.py::test_policy_survives_restart_and_tampering_is_detected` | `results.csv` (`TFINAL-01`) |
| **NFR** Abuse resistance (rate limits) | — | `test_backend_hardening.py::test_login_rate_limit_returns_429_with_retry_after`, `test_rate_limit_on_*` | pytest only |
| **NFR** Privacy of evidence (no PII or vectors in reports) | all cases | `test_threshold_engine.py::test_report_contains_no_identifiers_or_vectors`, `test_subgroup_engine.py::test_report_has_no_subject_identifiers`, `test_policy_reports.py::test_json_report_contains_no_pii_fields` | `results.json` |
| **NFR** Performance (decision latency) | all decision cases | — | `results.json` (`summary.decision_latency_ms`) |
| **NFR** Maintainability (test coverage) | — | full suite | `coverage.json` |

## 7. How to reproduce

```bash
python scripts/generate_fixtures.py --force      # synthetic liveness fixtures
python scripts/run_evaluation_suite.py           # writes docs/evidence/results.*, roc_t2.csv
python -m pytest -q
python -m pytest --cov=engine --cov=app --cov-report=term-missing \
       --cov-report=json:docs/evidence/coverage.json
```

## 8. Known limitations of the evidence

- **Synthetic data only.** T1, T2 and T5 use random-vector embeddings, and T3
  and T4 use generated images. Zero FAR/FRR/EER reflects separable synthetic
  classes, not a real model. Real-data results: **TODO: needs real dataset**
  (`FR3-T1-REAL` and `FR4-T5-REAL` are `SKIPPED`).
- **dlib is not installed.** `face_recognition`/`dlib` are missing from the
  test environment. One pytest is skipped, `engine/face_backends.py` is 52%
  covered, and image uploads use the non-biometric pixel-descriptor fallback.
  No `dlib-resnet-128d` embedding was measured.
- **Liveness thresholds are tuned per case.** T3-02/T3-03 use
  `votes_required=1`, and T4-02 uses `hf_max=0.6743` and `glare_max=0.01`
  (recorded in `results.json`). They show that the rules are policy-driven.
  They are not calibrated detection rates.
- **Rate limiting is per process.** Limits are kept in an in-memory counter on
  one machine. They are not shared across workers or hosts, and this was not
  tested with several instances.
- **The restart is simulated in-process.** The TestClient context is closed and
  the database engine disposed. The OS process does not restart.
- **One machine, one run.** Latency figures come from one run on a laptop-class
  machine. There is no load or concurrency testing.
- **The suite's encryption key is a test key.** The suite uses the published
  test key unless `BIOMETRIC_ENCRYPTION_KEY` is set. To use real embeddings with
  `--real-data-url`, the key that encrypted them must be supplied.
