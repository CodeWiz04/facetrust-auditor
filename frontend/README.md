# FaceTrust Auditor - Frontend

## Running against the backend

1. Backend `.env` (repo root) must contain `CORS_ORIGINS=http://127.0.0.1:5173`.
2. `cp .env.example .env` and set `VITE_API_BASE` if the API is not at
   `http://127.0.0.1:8000/api/v1` (the default when the variable is unset).
3. Start the UI with `npm run dev -- --host 127.0.0.1 --port 5173` and open
   **http://127.0.0.1:5173** - use `127.0.0.1`, not `localhost`, so the session and CSRF
   cookies set by the API are sent and readable.

Authentication uses the backend session cookie (`ft_session`, httponly). The CSRF token is
kept in memory and re-read from the `ft_csrf` cookie after a reload; nothing is stored in
`localStorage`. The UI hides actions by the server-provided role (admin, analyst, auditor),
but the backend remains the authority.

---

# React + TypeScript + Vite

This template provides a minimal setup to get React working in Vite with HMR and some Oxlint rules.

Currently, two official plugins are available:

- [@vitejs/plugin-react](https://github.com/vitejs/vite-plugin-react/blob/main/packages/plugin-react) uses [Oxc](https://oxc.rs)
- [@vitejs/plugin-react-swc](https://github.com/vitejs/vite-plugin-react/blob/main/packages/plugin-react-swc) uses [SWC](https://swc.rs/)

## React Compiler

The React Compiler is not enabled on this template because of its impact on dev & build performances. To add it, see [this documentation](https://react.dev/learn/react-compiler/installation).

## Expanding the Oxlint configuration

If you are developing a production application, we recommend enabling type-aware lint rules by installing `oxlint-tsgolint` and editing `.oxlintrc.json`:

```json
{
  "$schema": "./node_modules/oxlint/configuration_schema.json",
  "plugins": ["react", "typescript", "oxc"],
  "options": {
    "typeAware": true
  },
  "rules": {
    "react/rules-of-hooks": "error",
    "react/only-export-components": ["warn", { "allowConstantExport": true }]
  }
}
```

See the [Oxlint rules documentation](https://oxc.rs/docs/guide/usage/linter/rules) for the full list of rules and categories.
