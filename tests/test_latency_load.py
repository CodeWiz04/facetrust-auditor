"""Small load/concurrency latency checks that remain safe in normal CI."""

from __future__ import annotations

import statistics
import time
from concurrent.futures import ThreadPoolExecutor

from engine.hashing import config_hash
from engine.liveness import analyze_liveness_cues
from engine.policy import load_default_config
from tests.fixtures_liveness import fixture_image


def _timed_health_request(client) -> tuple[int, float]:
    started = time.perf_counter()
    response = client.get("/api/v1/health")
    return response.status_code, (time.perf_counter() - started) * 1000.0


def test_health_endpoint_handles_concurrent_requests(client):
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: _timed_health_request(client), range(24)))

    statuses = [status for status, _ in results]
    latencies = sorted(latency for _, latency in results)
    p95 = latencies[int(0.95 * (len(latencies) - 1))]

    assert set(statuses) == {200}
    assert p95 < 10_000.0


def test_liveness_analysis_is_concurrency_safe():
    config = load_default_config()
    digest = config_hash(config)
    image = fixture_image("LIVE-NORMAL")

    def classify(_: int) -> tuple[str, float]:
        decision, _ = analyze_liveness_cues(
            image, config, "liveness:concurrent", digest
        )
        return decision.outcome, decision.latency_ms

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(classify, range(16)))

    outcomes = [outcome for outcome, _ in results]
    latencies = [latency for _, latency in results]

    assert set(outcomes) == {"GENUINE_LIVE_SAMPLE"}
    assert statistics.median(latencies) >= 0
