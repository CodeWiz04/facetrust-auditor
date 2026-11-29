# FaceTrust Auditor Administrator Guide

## Administrative workflow

1. Start the API with a valid `BIOMETRIC_ENCRYPTION_KEY`.
2. Sign in with an administrator account.
3. Use the Users API or UI to review and assign `admin`, `analyst`, or `auditor` roles.
4. Use `/api/v1/policy` to tune allow-listed keys. Mutations require:
   - an authenticated admin session;
   - `X-CSRF-Token`;
   - `confirm: true`;
   - a reason of at least 5 characters.
5. Review `/api/v1/policy/history` and the hash-chained `/api/v1/audit/verify` result.

## Dataset and deletion

- Register subjects only after consent is documented and grant `consent_given: true`.
- Upload and embed images through `/api/v1/dataset/subjects/{id}/images`.
- Execute privacy deletion only through `/api/v1/deletion/subjects/{id}` with explicit confirmation.
- Keep real faces, consent forms, and private embeddings outside Git and exports.

## Verification

```powershell
python -m pytest -q
python scripts/verify_audit_chain.py
```
