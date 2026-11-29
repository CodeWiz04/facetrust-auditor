"""Integration tests for the liveness endpoint, evaluation run history, and run export (FR-5)."""

from __future__ import annotations

import io

from PIL import Image, ImageDraw


def _create_synthetic_image(is_attack: bool = False) -> bytes:
    """Create a synthetic PNG image for liveness and dataset testing."""
    if is_attack:
        # Uniform dark image triggers both LIV-BLURRY (variance=0) and LIV-TOO-DARK (mean=25 < 60)
        img = Image.new("RGB", (120, 120), color=(25, 25, 25))
    else:
        img = Image.new("RGB", (150, 150), color=(120, 140, 160))
        draw = ImageDraw.Draw(img)
        draw.rectangle([20, 20, 130, 130], fill=(200, 180, 150), outline=(0, 0, 0))
        draw.ellipse([40, 40, 60, 60], fill=(40, 40, 40))
        draw.ellipse([90, 40, 110, 60], fill=(40, 40, 40))
        draw.line([75, 65, 75, 85], fill=(80, 50, 50), width=2)
        draw.arc([50, 85, 100, 110], start=0, end=180, fill=(150, 50, 50), width=3)

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def test_evaluations_require_authentication(client):
    """Unauthenticated requests to /evaluations/* must return 401."""
    assert client.get("/api/v1/evaluations").status_code == 401
    assert client.get("/api/v1/evaluations/some-id").status_code == 401
    assert client.get("/api/v1/evaluations/some-id/export").status_code == 401
    png = _create_synthetic_image()
    res = client.post(
        "/api/v1/evaluations/liveness",
        files={"file": ("live.png", png, "image/png")},
    )
    assert res.status_code == 401


def test_liveness_endpoint_live_and_attack(client, api):
    """Authenticated admin/analyst can run liveness checks and audit entries record actor_id."""
    api.register_and_login(email="eval_admin@example.com")

    # 1. Genuine clear face sample
    live_png = _create_synthetic_image(is_attack=False)
    res_live = client.post(
        "/api/v1/evaluations/liveness",
        files={"file": ("live.png", live_png, "image/png")},
        headers=api.csrf_headers(),
    )
    assert res_live.status_code == 200
    data_live = res_live.json()
    assert data_live["status"] == "completed"
    assert data_live["rules_fired"] == []

    # 2. Uniform dark attack sample
    attack_png = _create_synthetic_image(is_attack=True)
    res_atk = client.post(
        "/api/v1/evaluations/liveness",
        files={"file": ("attack.png", attack_png, "image/png")},
        headers=api.csrf_headers(),
    )
    assert res_atk.status_code == 200
    data_atk = res_atk.json()
    assert data_atk["status"] == "flagged"
    assert len(data_atk["rules_fired"]) >= 1

    # Verify audit entries have non-null actor_id
    audit_res = client.get("/api/v1/audit/events")
    assert audit_res.status_code == 200
    events = audit_res.json()["items"]
    assert any(ev.get("actor_id") is not None for ev in events)


def test_list_evaluations_get_details_and_scoped_export(client, api):
    """List, get details, and export JSON/CSV scoped to run_id with REPORT_EXPORTED audit."""
    api.register_and_login(email="eval_export@example.com")

    png = _create_synthetic_image()
    r1 = client.post(
        "/api/v1/evaluations/liveness",
        files={"file": ("test1.png", png, "image/png")},
        headers=api.csrf_headers(),
    )
    assert r1.status_code == 200

    r2 = client.post(
        "/api/v1/evaluations/liveness",
        files={"file": ("test2.png", png, "image/png")},
        headers=api.csrf_headers(),
    )
    assert r2.status_code == 200

    # List evaluations
    list_res = client.get("/api/v1/evaluations")
    assert list_res.status_code == 200
    items = list_res.json()["items"]
    assert len(items) >= 2
    run_id_1 = items[0]["id"]
    run_id_2 = items[1]["id"]

    # Get details
    det_res = client.get(f"/api/v1/evaluations/{run_id_1}")
    assert det_res.status_code == 200
    assert det_res.json()["id"] == run_id_1

    # Export CSV scoped to run_id_1
    csv_res = client.get(f"/api/v1/evaluations/{run_id_1}/export?format=csv")
    assert csv_res.status_code == 200
    assert run_id_1 in csv_res.text
    assert run_id_2 not in csv_res.text

    # Export JSON scoped to run_id_1
    json_res = client.get(f"/api/v1/evaluations/{run_id_1}/export?format=json")
    assert json_res.status_code == 200
    assert len(json_res.json()["evaluation_runs"]) == 1
    assert json_res.json()["evaluation_runs"][0]["id"] == run_id_1

    # Verify REPORT_EXPORTED audit event
    audit_res = client.get("/api/v1/audit/events?event=REPORT_EXPORTED")
    assert audit_res.status_code == 200
    export_logs = [e for e in audit_res.json()["items"] if e.get("event") == "REPORT_EXPORTED"]
    assert len(export_logs) >= 2
