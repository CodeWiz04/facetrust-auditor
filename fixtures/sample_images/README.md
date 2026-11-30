# Consented sample images

This folder holds a **small set of real, consented face photos** used to
demonstrate the pipeline end to end. Unlike the synthetic fixtures in
`fixtures/generated/` and `fixtures/degraded/`, these are biometric data, so
every rule below is mandatory and enforced by `scripts/verify_fixtures.py`.

## Layout

```text
fixtures/sample_images/
├── README.md
├── .gitkeep
├── manifest.csv                  # consent manifest (pseudonymous)
└── <subject_code>/
    └── <condition>_<n>.jpg
```

- `subject_code` matches `^sub_[0-9]{3}$` (e.g. `sub_001`).
- `condition` is one of: `normal`, `dim`, `harsh`, `print_attack`, `screen_attack`.
- `n` is a number from 1 to 99 (e.g. `normal_1.jpg`, `print_attack_2.jpg`).
- Files must be real JPEGs (`.jpg`) between 100 and 4000 px per side and at
  most 5 MB (default policy limits in `engine/config/defaults.json`).

## Rules

1. **Pseudonymous codes only.** Folder names, file names and manifest rows use
   `sub_NNN` codes. Never use names, initials, student IDs or emails anywhere.
2. **Strip EXIF before committing.** No EXIF, GPS or camera metadata may remain
   in the committed file. For example (applies rotation, then rebuilds from pixels):
   `python -c "from PIL import Image, ImageOps; im=ImageOps.exif_transpose(Image.open('in.jpg')).convert('RGB'); Image.frombytes('RGB', im.size, im.tobytes()).save('out.jpg', quality=95)"`
3. **Signed consent is required.** Only subjects with a signed consent form are
   added. The signed forms and the full consent register (see
   `fixtures/consent_register_template.csv`) stay **offline**; only the
   `form_reference` ID links a code to its paper form.
4. **At most 5 subjects** are committed as samples.
5. **Withdrawal:** if a subject withdraws, delete their folder and manifest row
   in the next commit and withdraw them through the API.

## Consent manifest (`manifest.csv`)

One row per subject, in the `engine.consent` manifest schema. `image_file` is
the subject's folder name:

```csv
subject_id,consent_given,consent_date,purpose,image_file,group
sub_001,true,2026-11-20,evaluation,sub_001,undisclosed
```

`purpose` must be one of `evaluation`, `threshold_tuning`, `bias_audit`.

## Check before every commit

```bash
python scripts/verify_fixtures.py
```
