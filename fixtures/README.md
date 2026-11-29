# Safe test fixtures

This directory contains **synthetic, non-biometric** image fixtures used to
demonstrate FR-5 T3 (lighting variation) and T4 (printed/screen replay) cues.

## Privacy rules

- No real face images are stored here.
- No consent records, names, subject codes, EXIF, GPS, or camera metadata are stored here.
- Images are generated from raw pixels only by `scripts/generate_fixtures.py`.
- `fixtures/generated/` and `fixtures/degraded/` are ignored by Git; regenerate them locally.
- `fixtures/manifest_sample.csv` is the committed, sanitized manifest.

## Generate fixtures

From the project root:

```powershell
python scripts\generate_fixtures.py --force
```

This writes:

```text
fixtures/generated/live_normal.png
fixtures/generated/t3_dim.png
fixtures/generated/t3_harsh.png
fixtures/degraded/t4_printed.png
fixtures/degraded/t4_screen_replay.png
fixtures/generated/manifest_generated.csv
```

## Scenario map

| Fixture | Test case | Meaning | Expected cue |
|---|---|---|---|
| `live_normal.png` | T3 control | sharp, normal lighting | no lighting warning |
| `t3_dim.png` | T3 | underexposed but sharp | `LIV-TOO-DARK` |
| `t3_harsh.png` | T3 | overexposed but sharp | `LIV-TOO-BRIGHT` |
| `t4_printed.png` | T4 | soft, dark print-like replay | `LIV-BLURRY` |
| `t4_screen_replay.png` | T4 | display grid + glossy glare | `LIV-SCREEN-MOIRE`, `LIV-GLARE-DETECTED` |

## Manifest schema

`manifest_sample.csv` columns:

```text
fixture_id, filename, relative_path, test_case, scenario, expected_status,
expected_rule, width, height, format, sha256, privacy_class, notes
```

The SHA-256 values let a reviewer verify that a regenerated fixture matches the
documented evidence input without exposing biometric content.
