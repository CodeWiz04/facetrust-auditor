# Safe test fixtures

This directory contains two kinds of fixtures:

1. **Synthetic, non-biometric** images used to demonstrate FR-5 T3 (lighting
   variation) and T4 (printed/screen replay) cues (`generated/`, `degraded/`).
2. A small set of **consented sample photos** in `sample_images/` (see
   [Consented sample images](#consented-sample-images) below).

## Privacy rules (synthetic fixtures)

- No real face images are stored in `generated/` or `degraded/`.
- No consent records, names, EXIF, GPS, or camera metadata are stored here.
- Real face images live **only** in `sample_images/`, under the rules below.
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

## Consented sample images

`fixtures/sample_images/` is tracked in Git and holds at most 5 consented
subjects, laid out as:

```text
fixtures/sample_images/<subject_code>/<condition>_<n>.jpg
```

- `subject_code` matches `^sub_[0-9]{3}$`; pseudonymous codes only, never names.
- `condition` is one of `normal`, `dim`, `harsh`, `print_attack`, `screen_attack`.
- EXIF/GPS metadata must be stripped before committing.
- `fixtures/sample_images/manifest.csv` is the pseudonymous consent manifest
  (`engine.consent` schema, one row per subject, `image_file` = folder name).

Full rules: [`sample_images/README.md`](sample_images/README.md).

## Consent register

`consent_register_template.csv` shows the columns of the **offline** consent
register:

```text
subject_code, consent_given, consent_date, purpose, group, form_reference
```

`form_reference` is the ID written on the signed paper/PDF form; it must never
be a name. The filled-in register and the signed forms are kept offline and are
never committed. The template's rows (`sub_900`-`sub_902`, `FORM-EXAMPLE-*`)
are fake examples.

## Verify sample images

Run before every commit that touches `sample_images/`:

```bash
python scripts/verify_fixtures.py            # default: fixtures/sample_images
python scripts/verify_fixtures.py --dir path/to/folder --manifest path/to/manifest.csv
```

It exits non-zero if any folder/file name breaks the layout, any image fails
`engine.dataset_validator.validate_image` (default policy limits), any file
still carries EXIF/GPS metadata, more than 5 subjects are present, or a subject
has no consented row in the manifest (checked with
`engine.consent.evaluate_manifest`). An empty folder passes.

## Import sample images into a local API

With the API running locally (`uvicorn app.main:app`), import the verified
samples as subjects and images:

```bash
export FT_ADMIN_EMAIL=admin@example.test
export FT_ADMIN_PASSWORD='...'                # never hard-code or commit
python scripts/import_sample_fixtures.py      # default --api http://127.0.0.1:8000
```

The script re-runs the verification, logs in, creates each consented subject
from the manifest (reusing existing ones), uploads each image with the CSRF
header, and prints per image either `stored` with the embedding model name or
the API's rejection error code.
