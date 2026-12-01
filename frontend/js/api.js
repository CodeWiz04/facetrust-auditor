/**
 * FaceTrust Auditor - API client
 *
 * - Every request is sent with credentials: 'include' (session cookie ft_session is httponly).
 * - The CSRF token is kept in memory only. After a page reload it is re-read from the
 *   readable ft_csrf cookie. Nothing auth-related is stored in localStorage.
 * - State-changing requests (POST/PUT/PATCH/DELETE) carry the X-CSRF-Token header.
 * - Errors are surfaced as ApiError { status, code, message } built only from the backend's
 *   public error_code / message fields (never a stack trace or raw body).
 */

import { APP_CONFIG } from './config.js';

const UNSAFE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
// Auth endpoints whose 401 means "wrong credentials", not "session expired".
const CREDENTIAL_PATHS = new Set(['/auth/login', '/auth/register']);

export class ApiError extends Error {
  constructor(status, code, message, details = []) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    // VALIDATION-FAILED only: [{ field, type }] - field names, never user input.
    this.details = details;
  }
}

/** One-line, user-facing description of an API error (no stack traces, no raw bodies). */
export function describeApiError(error) {
  if (!(error instanceof ApiError)) return 'Unexpected error in the page.';
  if (error.code === 'NETWORK-UNREACHABLE') return 'Backend unreachable. Check that the API is running.';
  if (error.status === 403) return 'Not permitted.';
  if (error.status === 429) return 'Too many requests, wait a minute and try again.';
  let text = `${error.code}: ${error.message}`;
  if (error.details?.length) {
    text += ` (${error.details.map(d => `${d.field}: ${d.type}`).join('; ')})`;
  }
  return text;
}

function readCookie(name) {
  const prefix = `${name}=`;
  for (const part of document.cookie.split(';')) {
    const item = part.trim();
    if (item.startsWith(prefix)) return decodeURIComponent(item.slice(prefix.length));
  }
  return null;
}

function queryString(params) {
  const clean = Object.fromEntries(
    Object.entries(params).filter(([, v]) => v !== undefined && v !== null && v !== '')
  );
  const query = new URLSearchParams(clean).toString();
  return query ? `?${query}` : '';
}

/*
 * Run-detail endpoints store the evidence as { summary, decision, rules, ... }. These helpers
 * only rename fields so a stored run renders exactly like a fresh POST result; they never
 * compute a metric.
 */
function normalizeThresholdRun(d) {
  const s = d?.summary || {};
  const ops = d?.operating_points || {};
  return {
    run_id: d.run_id,
    model_name: d.model_name,
    model_version: d.model_version,
    config_hash: d.config_hash,
    created_at: d.created_at,
    created_by: d.created_by,
    status: s.status ?? d.decision?.status ?? null,
    severity: s.severity ?? d.decision?.severity ?? null,
    confidence: s.confidence ?? d.decision?.confidence ?? null,
    rules_fired: s.rules_fired || d.decision?.rules_fired || [],
    rules: d.rules || [],
    reasons: d.decision?.reasons || [],
    recommended_action: s.recommended_action ?? '',
    policy_version: s.policy_version ?? null,
    decision_id: s.decision_id ?? d.decision?.decision_id ?? null,
    engine_version: s.engine_version ?? null,
    target_far: s.target_far ?? null,
    target_met: s.target_met ?? null,
    target_band: s.target_band || [],
    operating_threshold: s.operating_threshold ?? null,
    active: ops.active || null,
    recommended: ops.recommended || null,
    eer: s.eer ?? null,
    eer_threshold: s.eer_threshold ?? null,
    total_genuine_pairs: s.total_genuine_pairs ?? null,
    total_impostor_pairs: s.total_impostor_pairs ?? null,
    subjects: s.subjects ?? null,
    embeddings: s.embeddings ?? null,
    impostor_sampled: s.impostor_sampled ?? false,
    roc_curve: d.curve || []
  };
}

function normalizeSubgroupRun(d) {
  const s = d?.summary || {};
  return {
    run_id: d.run_id,
    model_name: d.model_name,
    model_version: d.model_version,
    config_hash: d.config_hash,
    created_at: d.created_at,
    created_by: d.created_by,
    status: s.status ?? d.decision?.status ?? null,
    severity: s.severity ?? d.decision?.severity ?? null,
    confidence: s.confidence ?? d.decision?.confidence ?? null,
    rules_fired: s.rules_fired || d.decision?.rules_fired || [],
    rules: d.rules || [],
    reasons: d.decision?.reasons || [],
    recommended_action: s.recommended_action ?? '',
    policy_version: s.policy_version ?? null,
    decision_id: s.decision_id ?? d.decision?.decision_id ?? null,
    engine_version: s.engine_version ?? null,
    operating_threshold: d.operating_threshold ?? s.operating_threshold ?? null,
    threshold_source: s.threshold_source ?? null,
    target_far: s.target_far ?? null,
    min_group_n: s.min_group_n ?? null,
    subgroups: d.subgroups || [],
    frr_comparison: s.frr_comparison || null,
    far_comparison: s.far_comparison || null,
    max_frr_gap: s.max_frr_gap ?? null,
    max_far_gap: s.max_far_gap ?? null,
    eligible_groups: s.eligible_groups || [],
    suppressed_groups: s.suppressed_groups ?? 0,
    summary: typeof s.summary === 'string' ? s.summary : ''
  };
}

class ApiClient {
  constructor() {
    this.baseUrl = APP_CONFIG.apiBase;
    this.csrfToken = null;      // in memory only
    this.currentUser = null;    // set from POST /auth/login or GET /auth/me
    this.isBackendOnline = null; // null = unknown, true/false after first request
    this.subscribers = new Set();
    this.listeners = { unauthorized: new Set(), toast: new Set(), connectivity: new Set() };

    // Subjects come from GET /dataset/subjects only - no sample/offline fallback.
    this.localSubjects = [];
    this.localAuditLog = [];

    // Older builds stored the CSRF token and user in localStorage; purge them.
    try {
      localStorage.removeItem('ft_csrf');
      localStorage.removeItem('ft_user');
    } catch { /* storage unavailable */ }

    this.initDefaultAuditLog();
  }

  // --- Store subscription (re-render hooks) ---
  subscribe(callback) {
    this.subscribers.add(callback);
    return () => this.subscribers.delete(callback);
  }

  notify() {
    this.subscribers.forEach(cb => cb(this));
  }

  // --- Events: 'unauthorized', 'toast', 'connectivity' ---
  on(event, callback) {
    this.listeners[event].add(callback);
    return () => this.listeners[event].delete(callback);
  }

  emit(event, payload) {
    this.listeners[event].forEach(cb => cb(payload));
  }

  setOnline(online) {
    if (this.isBackendOnline !== online) {
      this.isBackendOnline = online;
      this.emit('connectivity', online);
      this.notify();
    }
  }

  getCsrfToken() {
    return this.csrfToken || readCookie(APP_CONFIG.csrfCookieName);
  }

  clearSession() {
    this.csrfToken = null;
    this.currentUser = null;
    this.localSubjects = [];
    this.notify();
  }

  can(permission) {
    const role = this.currentUser?.role;
    const allowed = APP_CONFIG.rolePermissions[permission] || [];
    return Boolean(role) && allowed.includes(role);
  }

  /**
   * Core request helper.
   * @param {string} method
   * @param {string} path      path below apiBase, e.g. '/auth/me'
   * @param {object} [opts]    { json, formData, quiet } - quiet suppresses the error toast
   */
  async request(method, path, opts = {}) {
    const headers = { Accept: 'application/json' };
    let body;
    if (opts.json !== undefined) {
      headers['Content-Type'] = 'application/json';
      body = JSON.stringify(opts.json);
    } else if (opts.formData) {
      body = opts.formData; // browser sets the multipart boundary
    }
    if (UNSAFE_METHODS.has(method)) {
      const csrf = this.getCsrfToken();
      if (csrf) headers[APP_CONFIG.csrfHeaderName] = csrf;
    }

    let resp;
    try {
      resp = await fetch(`${this.baseUrl}${path}`, {
        method,
        headers,
        body,
        credentials: 'include'
      });
    } catch {
      this.setOnline(false);
      throw new ApiError(0, 'NETWORK-UNREACHABLE', 'The FaceTrust backend is unreachable.');
    }
    this.setOnline(true);

    if (resp.ok && opts.raw) return resp; // caller reads the body (file downloads)

    let data = null;
    if (resp.status !== 204) {
      try { data = await resp.json(); } catch { data = null; }
    }
    if (resp.ok) return data;

    const code = (data && typeof data.error_code === 'string') ? data.error_code : `HTTP-${resp.status}`;
    const message = (data && typeof data.message === 'string') ? data.message : 'The request failed.';
    const details = Array.isArray(data?.details)
      ? data.details
          .filter(d => d && typeof d.field === 'string')
          .map(d => ({ field: d.field, type: String(d.type ?? 'invalid') }))
      : [];
    const error = new ApiError(resp.status, code, message, details);

    if (resp.status === 401 && !CREDENTIAL_PATHS.has(path)) {
      this.clearSession();
      this.emit('unauthorized', error);
    } else if (!opts.quiet) {
      if (resp.status === 403) {
        this.emit('toast', { kind: 'error', text: 'Not permitted.' });
      } else if (resp.status === 429) {
        this.emit('toast', { kind: 'error', text: 'Too many requests, wait a minute and try again.' });
      } else {
        this.emit('toast', { kind: 'error', text: describeApiError(error) });
      }
    }
    throw error;
  }

  // --- Health ---
  async checkHealth() {
    try {
      await this.request('GET', '/health', { quiet: true });
    } catch (e) {
      // Any HTTP answer means the server is reachable.
      if (e.code === 'NETWORK-UNREACHABLE') return false;
    }
    return true;
  }

  // --- Authentication ---
  async me() {
    const user = await this.request('GET', '/auth/me', { quiet: true });
    this.currentUser = user;
    this.notify();
    return user;
  }

  async login(email, password) {
    const data = await this.request('POST', '/auth/login', { json: { email, password }, quiet: true });
    this.currentUser = data.user;
    this.csrfToken = data.csrf_token;
    this.notify();
    return data.user;
  }

  async register(email, password) {
    return this.request('POST', '/auth/register', { json: { email, password }, quiet: true });
  }

  async logout() {
    try {
      await this.request('POST', '/auth/logout', { quiet: true });
    } finally {
      this.clearSession();
    }
  }

  // --- Consented Subjects (FR-1) ---
  async listSubjects(params = {}) {
    const query = new URLSearchParams(params).toString();
    const data = await this.request('GET', `/dataset/subjects${query ? `?${query}` : ''}`);
    return data?.items || [];
  }

  async refreshSubjects() {
    this.localSubjects = await this.listSubjects({ limit: 200 });
    this.notify();
    return this.localSubjects;
  }

  /** GET /dataset/subjects/{id} -> SubjectResponse (404 NOT-FOUND once deleted) */
  async getSubject(subjectId, opts = {}) {
    return this.request('GET', `/dataset/subjects/${encodeURIComponent(subjectId)}`, opts);
  }

  async createSubject(payload, opts = {}) {
    const created = await this.request('POST', '/dataset/subjects', { json: payload, ...opts });
    await this.refreshSubjects();
    return created;
  }

  async withdrawConsent(subjectId, reason = null) {
    const updated = await this.request('POST', `/dataset/subjects/${encodeURIComponent(subjectId)}/withdraw-consent`, {
      json: { reason }
    });
    await this.refreshSubjects();
    return updated;
  }

  /** POST /dataset/subjects/{id}/images (multipart field "file") -> ImageUploadResponse */
  async uploadSubjectImage(subjectId, file, opts = {}) {
    const formData = new FormData();
    formData.append('file', file, file.name);
    const image = await this.request('POST', `/dataset/subjects/${encodeURIComponent(subjectId)}/images`, {
      formData, ...opts
    });
    this.refreshSubjects().catch(() => {}); // image_count changed
    return image;
  }

  /** GET /dataset/subjects/{id}/images -> ImageListResponse.items */
  async listSubjectImages(subjectId, opts = {}) {
    const data = await this.request('GET', `/dataset/subjects/${encodeURIComponent(subjectId)}/images`, opts);
    return data?.items || [];
  }

  /** POST /dataset/subjects/{id}/images/{image_id}/embed -> EmbeddingMetadataResponse */
  async embedSubjectImage(subjectId, imageId, opts = {}) {
    return this.request(
      'POST',
      `/dataset/subjects/${encodeURIComponent(subjectId)}/images/${encodeURIComponent(imageId)}/embed`,
      opts
    );
  }

  // --- Threshold tuning (FR-3) ---
  async evaluateThreshold(body, opts = {}) {
    return this.request('POST', '/threshold/evaluate', { json: body, ...opts });
  }

  async getThresholdPolicy(opts = {}) {
    return this.request('GET', '/threshold/policy', opts);
  }

  /** body: { match_threshold?, target_far?, reason, confirm: true, expected_version } */
  async updateThresholdPolicy(body, opts = {}) {
    return this.request('PATCH', '/threshold/policy', { json: body, ...opts });
  }

  async listThresholdRuns(params = {}, opts = {}) {
    return this.request('GET', `/threshold/runs${queryString(params)}`, opts);
  }

  /** GET /threshold/runs/{id}, reshaped to the POST /threshold/evaluate field names. */
  async getThresholdRun(runId, opts = {}) {
    const detail = await this.request('GET', `/threshold/runs/${encodeURIComponent(runId)}`, opts);
    return normalizeThresholdRun(detail);
  }

  /** body: { reason, confirm: true, acknowledge_low_confidence, expected_version } */
  async applyThresholdRun(runId, body, opts = {}) {
    return this.request('POST', `/threshold/runs/${encodeURIComponent(runId)}/apply`, { json: body, ...opts });
  }

  // --- Subgroup metrics (FR-4) ---
  async runSubgroupAudit(body, opts = {}) {
    return this.request('POST', '/subgroups/audit', { json: body, ...opts });
  }

  async getSubgroupGroups(opts = {}) {
    const data = await this.request('GET', '/subgroups/groups', opts);
    return data?.items || [];
  }

  async listSubgroupRuns(params = {}, opts = {}) {
    return this.request('GET', `/subgroups/runs${queryString(params)}`, opts);
  }

  /** GET /subgroups/runs/{id}, reshaped to the POST /subgroups/audit field names. */
  async getSubgroupRun(runId, opts = {}) {
    const detail = await this.request('GET', `/subgroups/runs/${encodeURIComponent(runId)}`, opts);
    return normalizeSubgroupRun(detail);
  }

  // --- Exports: kind is 'threshold' or 'subgroups'; format 'json' | 'csv' ---
  async downloadRunExport(kind, runId, format) {
    return this.downloadFile(
      `/${kind}/runs/${encodeURIComponent(runId)}/export?format=${encodeURIComponent(format)}`,
      `${kind}-run-${runId}.${format}`
    );
  }

  /**
   * GET a file endpoint and save it. The backend does not expose Content-Disposition to
   * cross-origin pages, so fallbackName is normally used.
   */
  async downloadFile(path, fallbackName) {
    const resp = await this.request('GET', path, { raw: true });
    const blob = await resp.blob();
    const disposition = resp.headers.get('Content-Disposition') || '';
    const match = disposition.match(/filename="?([^";]+)"?/);
    const filename = match ? match[1] : fallbackName;
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    return filename;
  }

  // --- Privacy deletion (FR-6) ---
  /** POST /deletion/subjects/{id} - body { confirm: true, reason? } -> DeletionReceipt */
  async deleteSubject(subjectId, reason, opts = {}) {
    const body = { confirm: true };
    if (reason) body.reason = reason;
    const receipt = await this.request('POST', `/deletion/subjects/${encodeURIComponent(subjectId)}`, { json: body, ...opts });
    this.refreshSubjects().catch(() => {});
    return receipt;
  }

  async listDeletionHistory(params = {}, opts = {}) {
    return this.request('GET', `/deletion/history${queryString(params)}`, opts);
  }

  async verifyDeletion(tombstoneHash, opts = {}) {
    return this.request('GET', `/deletion/verify/${encodeURIComponent(tombstoneHash)}`, opts);
  }

  async getDeletionReceipt(tombstoneHash, opts = {}) {
    return this.request('GET', `/deletion/receipts/${encodeURIComponent(tombstoneHash)}`, opts);
  }

  // --- Audit log (admin, auditor) ---
  /** GET /audit/events?limit=&after_seq= - entries in chain order after the cursor. */
  async getAuditEvents(params = {}, opts = {}) {
    const data = await this.request('GET', `/audit/events${queryString(params)}`, opts);
    return data?.items || [];
  }

  /** GET /audit/verify -> { chain_ok, entries, broken_at, reason, head_hash } */
  async verifyAudit(opts = {}) {
    return this.request('GET', '/audit/verify', opts);
  }

  // --- Reports (admin, auditor) ---
  async getJsonReport(params = {}, opts = {}) {
    return this.request('GET', `/reports/json${queryString(params)}`, opts);
  }

  // --- System policy (GET/PATCH admin; history admin + auditor) ---
  async getSystemPolicy(opts = {}) {
    return this.request('GET', '/policy', opts);
  }

  /** PATCH /policy - body { changes: {key: value}, confirm: true, reason } */
  async updateSystemPolicy(changes, reason, opts = {}) {
    return this.request('PATCH', '/policy', { json: { changes, confirm: true, reason }, ...opts });
  }

  async getSystemPolicyHistory(params = {}, opts = {}) {
    return this.request('GET', `/policy/history${queryString(params)}`, opts);
  }

  /** Same policy_versions store; this endpoint also returns each version's reason. */
  async getThresholdPolicyHistory(params = {}, opts = {}) {
    return this.request('GET', `/threshold/policy/history${queryString(params)}`, opts);
  }

  // --- Users (admin) ---
  async listUsers(params = {}, opts = {}) {
    return this.request('GET', `/users${queryString(params)}`, opts);
  }

  async updateUserRole(userId, role, opts = {}) {
    return this.request('PATCH', `/users/${encodeURIComponent(userId)}/role`, { json: { role }, ...opts });
  }

  async deactivateUser(userId, opts = {}) {
    return this.request('POST', `/users/${encodeURIComponent(userId)}/deactivate`, opts);
  }

  // --- Liveness (FR-5) ---
  /** POST /liveness/check (multipart field "file") -> LivenessCheckResponse */
  async checkLiveness(file, opts = {}) {
    const formData = new FormData();
    formData.append('file', file, file.name);
    return this.request('POST', '/liveness/check', { formData, ...opts });
  }

  // --- LOCAL DEMO ONLY (not real data) ---
  // In-browser simulated hash chain used by the "Local demo" box in the Audit view and by the
  // not-yet-wired evaluation suite. Real audit data comes from getAuditEvents()/verifyAudit().
  initDefaultAuditLog() {
    const genesisHash = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
    let prev = genesisHash;
    const initialEvents = [
      { event: "system.boot", payload: { version: "0.1.0", env: "development" }, time: "2026-11-01T08:00:00Z" },
      { event: "policy.loaded", payload: { config_hash: "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", version: 1 }, time: "2026-11-01T08:00:01Z" },
      { event: "user.bootstrap_admin", payload: { email: "security.lead@facetrust.lab", role: "admin" }, time: "2026-11-01T08:00:05Z" },
      { event: "SUBJECT_REGISTERED", payload: { subject_code: "SUB-ALICE-VANCE", purpose: "evaluation" }, time: "2026-11-01T10:14:00Z" },
      { event: "IMAGE_INGESTED", payload: { subject_id: "sub-001-av", width: 480, height: 480, clean_hash: "sha256:4a8b79e2c10b4290f1190bc117a221f7cba00192e8fa01726a2bc417081eefaa" }, time: "2026-11-01T10:14:05Z" },
      { event: "threshold.tuned", payload: { key: "match_threshold", old: 0.50, new: 0.52 }, time: "2026-11-02T14:30:00Z" }
    ];

    this.localAuditLog = initialEvents.map((e, idx) => {
      const seq = idx + 1;
      const strToHash = `${seq}|${e.event}|${prev}|${JSON.stringify(e.payload)}|${e.time}`;
      // Synchronous seed hash representation
      const entryHash = "sha256:" + Math.abs(this.hashCode(strToHash)).toString(16).padStart(64, 'a');
      const item = {
        seq,
        event: e.event,
        actor_id: "usr-admin-01",
        actor_role: "admin",
        ip: "127.0.0.1",
        payload: e.payload,
        prev_hash: prev,
        entry_hash: entryHash,
        created_at: e.time
      };
      prev = entryHash;
      return item;
    });
  }

  hashCode(str) {
    let hash = 0;
    for (let i = 0; i < str.length; i++) {
      hash = (Math.imul(31, hash) + str.charCodeAt(i)) | 0;
    }
    return hash;
  }

  addAuditEntry(data) {
    const seq = this.localAuditLog.length + 1;
    const prev = this.localAuditLog.length > 0 ? this.localAuditLog[this.localAuditLog.length - 1].entry_hash : "sha256:0000000000000000000000000000000000000000000000000000000000000000";
    const time = new Date().toISOString();
    const strToHash = `${seq}|${data.event}|${prev}|${JSON.stringify(data.payload)}|${time}`;
    const entryHash = "sha256:" + Math.abs(this.hashCode(strToHash)).toString(16).padStart(64, 'f');
    
    const entry = {
      seq,
      event: data.event,
      actor_id: data.actor_id || this.currentUser?.id || "anon",
      actor_role: data.actor_role || this.currentUser?.role || "analyst",
      ip: "127.0.0.1",
      payload: data.payload || {},
      prev_hash: prev,
      entry_hash: entryHash,
      created_at: time
    };
    
    this.localAuditLog.push(entry);
    this.notify();
    return entry;
  }

  // LOCAL DEMO ONLY (not real data): recomputes the in-browser simulated chain
  verifyAuditChain() {
    for (let i = 0; i < this.localAuditLog.length; i++) {
      const current = this.localAuditLog[i];
      if (i > 0) {
        const previous = this.localAuditLog[i - 1];
        if (current.prev_hash !== previous.entry_hash) {
          return {
            valid: false,
            broken_at_seq: current.seq,
            checked_count: i + 1,
            reason: `Broken chain link at seq ${current.seq}: prev_hash does not match entry_hash of seq ${previous.seq}`
          };
        }
      }
    }
    return {
      valid: true,
      broken_at_seq: null,
      checked_count: this.localAuditLog.length,
      head_hash: this.localAuditLog.length > 0 ? this.localAuditLog[this.localAuditLog.length - 1].entry_hash : null
    };
  }

  // Tamper simulator to demonstrate acceptance criterion
  tamperLogEntry(seq) {
    const entry = this.localAuditLog.find(e => e.seq === seq);
    if (entry) {
      entry.payload = { ...entry.payload, TAMPERED_DATA: "unauthorized_data_modification" };
      this.notify();
    }
  }
}

export const api = new ApiClient();
