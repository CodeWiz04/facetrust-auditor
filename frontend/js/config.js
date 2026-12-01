/**
 * FaceTrust Auditor - frontend configuration.
 *
 * Holds only connection settings, UI labels and the UI role matrix. It holds NO policy values
 * (thresholds, limits, liveness cut-offs): those are read from the server (GET /policy,
 * GET /threshold/policy) and every decision is made by the backend.
 */

export const APP_CONFIG = {
  appName: "FaceTrust Auditor",
  
  // API Base URL. Set VITE_API_BASE in frontend/.env (see .env.example).
  // Open the UI on http://127.0.0.1:5173 so the ft_csrf cookie set by the API
  // (127.0.0.1:8000) is readable from document.cookie.
  apiBase: import.meta.env.VITE_API_BASE ?? "http://127.0.0.1:8000/api/v1",

  // Session cookies & headers (names match app/core/config.py)
  sessionCookieName: "ft_session", // httponly - never readable by JS
  csrfCookieName: "ft_csrf",
  csrfHeaderName: "X-CSRF-Token",
  
  // Labels and input hints for the tunables GET /policy lists. Ranges mirror engine/policy.py
  // TUNABLES; the server validates every value.
  tunableRanges: {
    "match_threshold": { type: "float", min: -1.0, max: 1.0, step: 0.01, label: "Biometric Matching Threshold", desc: "Cosine similarity cut-off for identity accept" },
    "target_far": { type: "float", min: 0.0001, max: 0.5, step: 0.001, label: "Target False Accept Rate (FAR)", desc: "Security operating point for verification" },
    "min_group_n": { type: "int", min: 5, max: 1000, step: 1, label: "Minimum Subgroup Sample Size (N)", desc: "Threshold to flag statistical bias uncertainty" },
    "liveness.blur_min": { type: "float", min: 1.0, max: 5000.0, step: 1.0, label: "Liveness: Minimum Blur Variance", desc: "Laplacian edge score below which image is flagged as blurred/re-print" },
    "liveness.hf_max": { type: "float", min: 0.0, max: 1.0, step: 0.01, label: "Liveness: Max High-Frequency Ratio", desc: "FFT high-pass spectral ratio above which moire/halftone screen is flagged" },
    "liveness.glare_max": { type: "float", min: 0.0, max: 1.0, step: 0.005, label: "Liveness: Max Specular Glare Ratio", desc: "Percentage of saturated pixels signaling screen/print paper reflection" },
    "liveness.bright_min": { type: "float", min: 0.0, max: 255.0, step: 1.0, label: "Liveness: Minimum Brightness", desc: "Lower lum threshold rejecting underexposed frames" },
    "liveness.bright_max": { type: "float", min: 0.0, max: 255.0, step: 1.0, label: "Liveness: Maximum Brightness", desc: "Upper lum threshold rejecting washed out flash frames" },
    "liveness.votes_required": { type: "int", min: 1, max: 3, step: 1, label: "Liveness: Votes Required for Spoof", desc: "Number of cue violations needed to declare presentation attack" }
  },

  // User roles - must match app/models/user.py UserRole
  roles: {
    ADMIN: "admin",
    ANALYST: "analyst",
    AUDITOR: "auditor"
  },

  // UI role matrix (task file section 0.2). This only hides/disables controls;
  // the backend remains the authority and answers 403 on any forced request.
  rolePermissions: {
    "subject.read": ["admin", "analyst", "auditor"],
    "subject.write": ["admin", "analyst"],      // create subject, upload image, withdraw consent
    "evaluation.run": ["admin", "analyst"],
    "liveness.check": ["admin", "analyst"],
    "subject.delete": ["admin"],                // FR-6 deletion
    "policy.write": ["admin"],
    "users.manage": ["admin"],
    "audit.read": ["admin", "auditor"],         // audit log / verify chain
    "reports.read": ["admin", "auditor"],       // /reports/json, /reports/csv
    "policy.read": ["admin", "auditor"]         // /policy/history (GET /policy is admin only)
  }
};
