# facetrust-auditor
A consent-based facial recognition security lab for bias evaluation, threshold tuning, liveness testing, and privacy-preserving auditing.

## Backend setup

```powershell
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --reload --port 8000
```

For dlib-based 128-d face embeddings, install `requirements-face.txt` on a compatible environment.

## Verification

```powershell
python -m pytest -q
python scripts/run_evaluation_suite.py
```

The MHarrisT P1-1, P1-2, P2-4, and P0-7 scoped implementation is verified on the feature branch.
