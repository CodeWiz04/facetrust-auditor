#!/usr/bin/env python3
"""Measure FR-5 false-positive/false-negative rates and decision latency.

Uses the calibrated liveness policy by default so the reported rates describe
the proposed thresholds rather than the per-case tuned values.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.liveness_metrics import evaluate_rates, suggest_thresholds  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=None, help="optional JSON output path")
    parser.add_argument(
        "--use-default-policy",
        action="store_true",
        help="measure the current defaults instead of the calibrated patch",
    )
    args = parser.parse_args(argv)

    config = None if args.use_default_policy else suggest_thresholds()[0]
    payload = evaluate_rates(config)
    rendered = json.dumps(payload, indent=2, sort_keys=True)
    if args.out:
        args.out.write_text(rendered + "\n", encoding="utf-8")
        print(f"wrote {args.out}")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
