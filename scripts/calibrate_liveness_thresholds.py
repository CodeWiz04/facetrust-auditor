#!/usr/bin/env python3
"""Calibrate FR-5 liveness thresholds from the labelled synthetic fixtures.

The script does not change policy state. It prints a validated patch that can
be applied through the normal policy API, or written to a JSON file with --out.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.liveness_metrics import suggest_thresholds  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=None, help="optional JSON output path")
    args = parser.parse_args(argv)

    _, report = suggest_thresholds()
    payload = {
        "source": "synthetic-labelled-fixtures",
        "changes": report["changes"],
        "measurements": report["measurements"],
    }
    rendered = json.dumps(payload, indent=2, sort_keys=True)
    if args.out:
        args.out.write_text(rendered + "\n", encoding="utf-8")
        print(f"wrote {args.out}")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
