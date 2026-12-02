# facetrust-auditor
A consent-based facial recognition security lab for bias evaluation, threshold tuning, liveness testing, and privacy-preserving auditing.

## Backend setup

```powershell
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --reload --port 8000
```

For dlib-based 128-d face embeddings, install `requirements-face.txt` on a compatible environment.

## Run from VS Code

The local `.vscode/` folder (gitignored) contains ready-to-run tasks and debug configs.

1. Open the repository folder in VS Code.
2. Install the **Python** extension and select `.venv\Scripts\python.exe` as the interpreter.
3. Press `Ctrl+Shift+B`, or run **Terminal -> Run Task -> Run: Backend + Frontend**.
4. Open <http://127.0.0.1:5173>.

Other tasks: `Setup: backend dependencies`, `Setup: frontend dependencies`,
`Test: backend`, `Lint: frontend`, `Build: frontend`, `Check: project health`,
and `Check: project health (fast)`.

To debug, open **Run and Debug** and choose **Full app (backend + frontend)**
(backend breakpoints plus Chrome against the Vite UI), or run the two
`Backend: FastAPI (debug)` / `Frontend: Chrome` configurations separately.

## Verification

```powershell
python -m pytest -q
python scripts/run_evaluation_suite.py
```

To check the whole project in one go (git/branch state, toolchain, backend import
and tests, frontend lint/build, and live service health):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\check_project.ps1
```

Use `-SkipTests` and/or `-SkipFrontend` for a quick environment check, and
`-IncludeEvaluation` to also regenerate the evidence suite (it rewrites
`docs/evidence`).

