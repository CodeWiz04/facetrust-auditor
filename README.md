# FaceTrust Auditor

A consent-based facial recognition security lab: threshold tuning, subgroup bias
audits, basic liveness cues and privacy-preserving deletion, all behind an
authenticated, audited API.

## What it does

| FR | Feature | Where |
|---|---|---|
| FR-1 | Consented dataset: subjects, purposes, consent withdrawal, validated uploads | `app/services/dataset_service.py`, `engine/consent.py` |
| FR-2 | 128-d embeddings, encrypted at rest (Fernet) | `app/services/embedding_service.py`, `engine/face_backends.py` |
| FR-3 | FAR/FRR with 95% CIs, ROC/DET, EER, recommended threshold, versioned policy | `engine/threshold.py`, `docs/THRESHOLD_TUNING.md` |
| FR-4 | Per-group FAR/FRR, significance-tested disparity, small-cell suppression | `engine/subgroup.py`, `docs/FR4_SUBGROUP_METRICS.md` |
| FR-5 | Liveness cues: lighting, blur, print/screen replay | `engine/liveness.py` |
| FR-6 | Subject deletion with shredding and a verifiable tombstone receipt | `docs/FR6_PRIVACY_DELETION.md` |

Every decision carries the rules that fired, the reasons, the `config_hash` and the
`policy_version`. Every state change is written to a hash-chained audit log
(`GET /api/v1/audit/verify`).

## Layout

```
app/        FastAPI backend (API, services, models, auth/CSRF/RBAC, audit)
engine/     Pure security engine — no web or DB code
frontend/   Vite + vanilla JS UI
scripts/    Seeding, fixtures, evaluation suite, audit/report tools
tests/      pytest suite
docs/       Guides, test plan, evidence, final report
```

## Requirements

- Python 3.10–3.12 recommended (3.13+ works for everything except dlib)
- Node 20+ for the frontend

## Setup

From the project root:

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install -r requirements.txt
cp .env.example .env               # Windows: copy .env.example .env
```

In `.env`, set at least:

```bash
SECRET_KEY=<python -c "import secrets; print(secrets.token_hex(32))">
BIOMETRIC_ENCRYPTION_KEY=<python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())">
CORS_ORIGINS=http://127.0.0.1:5173
```

Check what works on your machine:

```bash
python scripts/check_env.py
```

## Running

**Backend** (project root, venv active):

```bash
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

API docs: http://127.0.0.1:8000/docs

**Frontend** (second terminal):

```bash
cd frontend
npm install
npm run dev -- --host 127.0.0.1 --port 5173
```

Open http://127.0.0.1:5173. Use `127.0.0.1`, not `localhost`, for both. The session
and CSRF cookies are bound to the host, and mixing the two makes requests fail
with 401/403.

**First login:** the first account you register becomes admin
(`BOOTSTRAP_FIRST_USER_ADMIN=true`). Assign `analyst` and `auditor` roles from the
Users page. See [`docs/ADMIN_GUIDE.md`](docs/ADMIN_GUIDE.md).

**Demo data** for threshold and subgroup runs:

```bash
python scripts/seed_threshold_demo.py          # balanced groups
python scripts/seed_threshold_demo.py --bias   # group_c gets 3x noise
python scripts/seed_threshold_demo.py --reset  # remove demo subjects
```

## Embedding backends

Select the backend with `FACE_EMBEDDING_BACKEND`:

| Value | Model | Install | Use for |
|---|---|---|---|
| `dlib` (default) | `dlib-resnet-128d` via `face_recognition` | `requirements-face.txt` (needs `build-essential`, `cmake`, Python ≤ 3.12) | Real consented face images |
| `deepface` | Facenet 128-d | `requirements-real-embeddings.txt` | Alternative real backend |
| `pixel` | `pixel-descriptor-fallback` | nothing | Synthetic data, demos, tests |

How the backends behave:

- **Real backends fail closed.** If `dlib` or `deepface` is selected but not
  installed, **Extract embedding** returns `EMB-BACKEND-UNAVAILABLE`. It is not
  silently replaced with the pixel descriptor.
- **`pixel` must be chosen explicitly.** It is a pixel statistic, not a biometric
  template, and it is labelled `pixel-descriptor-fallback` everywhere it appears.
- **Vectors are shown only for `pixel`.** For the synthetic descriptor, the API
  returns `vector_preview` and `vector_l2_norm`, and the Dataset page shows them
  under **Show vector**. Real face embeddings never leave the server: those
  fields are `null` and the UI says the vector stays encrypted.
- **No backend writes vectors to the audit log.**

Real face detectors correctly reject synthetic images. That is why the evaluation
suite defaults to `pixel`; set `FACE_EMBEDDING_BACKEND=dlib` to override it.

## Tests and evidence

```bash
python -m pytest -q
python scripts/run_evaluation_suite.py
python scripts/verify_audit_chain.py
```

The suite runs T1–T6 and T-final and writes `docs/evidence/results.json`,
`results.csv` and `roc_t2.csv`. The `*-REAL` cases are `SKIPPED` until real
consented `dlib-resnet-128d` embeddings exist. To add them, see
[`fixtures/README.md`](fixtures/README.md), then use `scripts/verify_fixtures.py`
and `scripts/import_sample_fixtures.py`.

Results and the test matrix: [`docs/TEST_PLAN_AND_RESULTS.md`](docs/TEST_PLAN_AND_RESULTS.md).

## Documentation

| Document | Contents |
|---|---|
| [USER_GUIDE](docs/USER_GUIDE.md) | Using the UI as analyst or auditor |
| [ADMIN_GUIDE](docs/ADMIN_GUIDE.md) | Roles, policy changes, keys, deployment |
| [BACKEND_API](docs/BACKEND_API.md) | Endpoints, error codes |
| [ARCHITECTURE_AND_THREAT_MODEL](docs/ARCHITECTURE_AND_THREAT_MODEL.md) | Design and threats |
| [THRESHOLD_TUNING](docs/THRESHOLD_TUNING.md) | FR-3 |
| [FR4_SUBGROUP_METRICS](docs/FR4_SUBGROUP_METRICS.md) | FR-4 |
| [FR6_PRIVACY_DELETION](docs/FR6_PRIVACY_DELETION.md) | FR-6 |
| [LIMITATIONS_AND_ETHICS](docs/LIMITATIONS_AND_ETHICS.md) | What this does not prove |
| [DEMO_SCRIPT](docs/DEMO_SCRIPT.md) | 10–15 minute walkthrough |
| [FINAL_REPORT](docs/FINAL_REPORT.md) | Project report |

## Troubleshooting

| Problem | Fix |
|---|---|
| `ModuleNotFoundError: No module named 'app'` | Run uvicorn from the project root, not from `frontend/` |
| `uvicorn`/`fastapi` not found | Activate the venv and use `python -m uvicorn` |
| `vite: not found` | Run `npm install` inside `frontend/` |
| 401/403 on every request from the UI | Use `127.0.0.1` for both servers and set `CORS_ORIGINS` |
| `EMB-BACKEND-UNAVAILABLE` on Extract | Install the real backend, or set `FACE_EMBEDDING_BACKEND=pixel` for synthetic data |
| dlib fails to build | Use Python 3.10–3.12 and install `build-essential` and `cmake` first |
