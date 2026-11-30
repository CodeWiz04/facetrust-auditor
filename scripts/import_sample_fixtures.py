#!/usr/bin/env python3
"""Import consented sample images into a running local FaceTrust API.

Steps:
  1. Run scripts/verify_fixtures.py checks; refuse to import if any fail.
  2. Log in as an admin (credentials from FT_ADMIN_EMAIL / FT_ADMIN_PASSWORD).
  3. Create each subject from the consent manifest (reuse it if it exists).
  4. Upload each image with the CSRF header, then fetch its embedding metadata.

Per image it prints: stored (image id), the embedding model name, or the
rejection error code returned by the API. Credentials are never printed.

Usage:
  export FT_ADMIN_EMAIL=admin@example.test
  export FT_ADMIN_PASSWORD=...            # never hard-code or commit this
  python scripts/import_sample_fixtures.py [--api http://127.0.0.1:8000]
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine.consent import evaluate_manifest, parse_manifest  # noqa: E402
from engine.hashing import config_hash  # noqa: E402
from engine.policy import load_default_config  # noqa: E402
from scripts.verify_fixtures import (  # noqa: E402
    DEFAULT_SAMPLE_DIR,
    IMAGE_RE,
    MANIFEST_NAME,
    verify,
)

DEFAULT_API = "http://127.0.0.1:8000"
EMAIL_ENV = "FT_ADMIN_EMAIL"
PASSWORD_ENV = "FT_ADMIN_PASSWORD"


def _error_code(resp: httpx.Response) -> str:
    try:
        body = resp.json()
    except ValueError:
        return f"HTTP-{resp.status_code}"
    if isinstance(body, dict) and body.get("error_code"):
        return str(body["error_code"])
    return f"HTTP-{resp.status_code}"


def login(client: httpx.Client, email: str, password: str) -> str:
    """Log in; the session cookie is kept by the client. Returns the CSRF token."""
    resp = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    if resp.status_code != 200:
        raise SystemExit(f"login failed: {_error_code(resp)}")
    return resp.json()["csrf_token"]


def ensure_subject(client: httpx.Client, csrf: str, row: dict) -> str | None:
    """Create the subject (or reuse an existing one). Returns subject_code or None."""
    code = row["subject_id"]
    payload = {
        "subject_code": code,
        "consent_given": True,
        "consent_date": row["consent_date"],
        "purpose": row["purpose"],
        "group": row.get("group") or "undisclosed",
    }
    resp = client.post("/api/v1/dataset/subjects", json=payload,
                       headers={"X-CSRF-Token": csrf})
    if resp.status_code == 201:
        print(f"{code}: subject created")
        return code
    existing = client.get(f"/api/v1/dataset/subjects/{code}")
    if existing.status_code == 200:
        status = existing.json().get("consent_status")
        if status != "granted":
            print(f"{code}: subject exists with consent_status={status}; skipped")
            return None
        print(f"{code}: subject already exists; reusing")
        return code
    print(f"{code}: subject NOT created ({_error_code(resp)})")
    return None


def upload_image(client: httpx.Client, csrf: str, code: str, path: Path) -> bool:
    label = f"  {code}/{path.name}"
    with path.open("rb") as fh:
        resp = client.post(
            f"/api/v1/dataset/subjects/{code}/images",
            files={"file": (path.name, fh, "image/jpeg")},
            headers={"X-CSRF-Token": csrf},
        )
    if resp.status_code != 201:
        print(f"{label}: REJECTED {_error_code(resp)}")
        return False
    body = resp.json()
    image_id = body["id"]
    # The upload already stored an embedding; /embed returns its model metadata.
    # This route only accepts the subject's internal UUID, not its code.
    emb = client.post(f"/api/v1/dataset/subjects/{body['subject_id']}/images/{image_id}/embed",
                      headers={"X-CSRF-Token": csrf})
    if emb.status_code == 200:
        meta = emb.json()
        print(f"{label}: stored image_id={image_id} "
              f"embedding={meta['model_name']} {meta['model_version']} dim={meta['vector_dim']}")
    else:
        print(f"{label}: stored image_id={image_id} "
              f"(embedding metadata unavailable: {_error_code(emb)})")
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--api", default=DEFAULT_API, help=f"API base URL (default {DEFAULT_API})")
    parser.add_argument("--dir", type=Path, default=DEFAULT_SAMPLE_DIR)
    parser.add_argument("--manifest", type=Path, default=None,
                        help="consent manifest (default: <dir>/manifest.csv)")
    args = parser.parse_args(argv)
    manifest = args.manifest or args.dir / MANIFEST_NAME

    email = os.environ.get(EMAIL_ENV)
    password = os.environ.get(PASSWORD_ENV)
    if not email or not password:
        print(f"set {EMAIL_ENV} and {PASSWORD_ENV} in the environment", file=sys.stderr)
        return 2

    report = verify(args.dir, manifest)
    if not report.ok:
        print("verify_fixtures failed; fix these before importing:")
        for violation in report.violations:
            print(f"  - {violation}")
        return 1
    if report.subjects == 0:
        print("no sample subjects found; nothing to import")
        return 0

    config = load_default_config()
    limits = config["limits"]
    data = manifest.read_bytes()
    raw_rows = parse_manifest(data, limits)
    consented = {
        record.subject_id
        for _, _, record in evaluate_manifest(data, limits, config_hash(config))
        if record is not None
    }

    uploaded = rejected = 0
    with httpx.Client(base_url=args.api.rstrip("/"), timeout=120.0) as client:
        csrf = login(client, email, password)
        for row in raw_rows:
            code = row["subject_id"]
            folder = args.dir / code
            if code not in consented or not folder.is_dir():
                continue
            if ensure_subject(client, csrf, row) is None:
                continue
            for path in sorted(folder.iterdir()):
                if not IMAGE_RE.match(path.name):
                    continue
                if upload_image(client, csrf, code, path):
                    uploaded += 1
                else:
                    rejected += 1
        client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf})

    print(f"done: {uploaded} stored, {rejected} rejected")
    return 0 if rejected == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
