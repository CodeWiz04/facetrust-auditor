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

## Build

```powershell
npm run build
npm run lint
```

The application is plain JavaScript served by Vite; the `index.html` entry loads the
modules in `js/`. The legacy React/TypeScript template files are unused by the app.
