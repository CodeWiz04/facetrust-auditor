/**
 * FaceTrust Auditor - Main Application Controller
 * Wires reactive UI, telemetry, charts, role-based views, and security workflows
 */

import { api, describeApiError } from './api.js';
import { renderDetCurve, renderDisparityChart, renderThresholdCurve } from './charts.js';
import { APP_CONFIG } from './config.js';
import { EvaluationSuite } from './evaluations.js';
import { Icons } from './icons.js';
import { buildEvidencePackage, downloadJson, downloadLatestRunExport, summarizePackage } from './reports.js';

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, ch => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[ch]));
}

function shortHash(value, n = 18) {
  const text = String(value ?? '');
  return text.length > n ? `${text.slice(0, n)}…` : text;
}

function fmtTime(value) {
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? '' : d.toLocaleString();
}

// Display helpers: they format values from the API, they never derive new metrics.
function fmtPct(rate, digits = 2) {
  return rate == null || Number.isNaN(Number(rate)) ? 'n/a' : `${(Number(rate) * 100).toFixed(digits)}%`;
}

function fmtCi(ci) {
  return Array.isArray(ci) && ci.length === 2 ? `[${fmtPct(ci[0])} – ${fmtPct(ci[1])}]` : '';
}

function fmtNum(value) {
  return value == null ? 'n/a' : escapeHtml(value);
}

function statusBadge(status) {
  const cls = status === 'completed' ? 'badge-success' : status === 'flagged' ? 'badge-warning' : status ? 'badge-danger' : 'badge-neutral';
  return `<span class="badge ${cls}">${escapeHtml(status ?? 'unknown')}</span>`;
}

function severityBadge(severity) {
  const cls = { info: 'badge-info', low: 'badge-neutral', medium: 'badge-warning', high: 'badge-danger', critical: 'badge-danger' }[severity] || 'badge-neutral';
  return `<span class="badge ${cls}">${escapeHtml(severity ?? 'n/a')}</span>`;
}

function rulesBadges(rules) {
  if (!rules?.length) return `<span style="font-size:11px; color:#64748B;">none</span>`;
  return rules.map(r => `<span class="badge badge-neutral" style="margin:1px;">${escapeHtml(r)}</span>`).join(' ');
}

// Mirrors REASON_PATTERN in app/schemas/threshold.py (printable, 5-500 chars).
// oxlint-disable-next-line no-control-regex
const REASON_RE = /^[^\x00-\x1f\x7f]{5,500}$/;

const LIVENESS_CUE_LABELS = {
  blur_variance: 'Sharpness (Laplacian variance)',
  hf_ratio: 'High-frequency ratio (moiré)',
  glare_ratio: 'Glare ratio (saturated pixels)',
  mean_brightness: 'Mean brightness',
  attack_votes: 'Rule votes',
  liveness_score: 'Liveness score'
};

class AppController {
  constructor() {
    this.activeView = "dashboard";
    // T1-T6 / T-final run against the backend (frontend/js/evaluations.js).
    this.evalSuite = new EvaluationSuite({
      toast: (text, kind) => this.showToast(text, kind),
      onChange: () => this.updateTelemetryAndState()
    });
    
    // FR-2: subject selected in the Embeddings view, and embedding metadata returned by
    // POST …/embed this session, keyed by image id (the upload response has no model fields).
    this.embedSubjectId = null;
    this.embeddingMeta = new Map();
    this.embedErrors = new Map();

    // FR-3 / FR-4: results shown in the views (fresh POST response or a loaded run).
    this.policy = null;
    this.thresholdResult = null;
    this.subgroupResult = null;
    this.confirmHandler = null;

    // Audit (server): last /audit/verify result and the cursor stack for /audit/events paging.
    this.auditStatus = null;
    this.auditCursors = [0];      // after_seq values of the pages visited
    this.auditPage = [];          // events on the current page
    // Deletion / users paging, last receipt, pending deletion target, loaded system policy.
    this.deletionOffset = 0;
    this.usersOffset = 0;
    this.lastReceipt = null;
    this.deleteTarget = null;
    this.systemPolicy = null;
  }

  async init() {
    this.injectIcons();
    this.bindEvents();
    this.bindAuthUI();


    // Subscribe to API store updates
    api.subscribe(() => this.updateTelemetryAndState());
    api.on('unauthorized', () => {
      this.evalSuite.reset();
      this.showAuthView('Your session has ended. Please sign in again.');
    });
    api.on('toast', ({ kind, text }) => this.showToast(text, kind));
    api.on('connectivity', online => {
      this.setOfflineBanner(!online);
      if (!online) {
        // Drop cached server state so nothing stale is presented as current.
        this.auditStatus = null;
        this.policy = null;
        this.updateTelemetryAndState();
      }
    });

    await this.bootstrapSession();
  }

  // --- Session bootstrap: GET /auth/me -> 200 app, 401 login, network error -> banner ---
  async bootstrapSession() {
    try {
      await api.me();
      await this.enterApp();
    } catch (e) {
      if (e.code === 'NETWORK-UNREACHABLE') {
        this.showAuthView();
      } else if (e.status === 401) {
        this.showAuthView();
      } else {
        this.showAuthView(`${e.code}: ${e.message}`);
      }
    }
  }

  async enterApp() {
    document.getElementById('auth-view').hidden = true;
    document.getElementById('app-shell').hidden = false;
    this.renderUserHeader();
    this.updateRolePermissionsUI();
    try {
      await api.refreshSubjects();
    } catch {
      // error toast / banner / login view already handled by the API client
    }
    if (!api.currentUser) return; // a 401 during refresh already switched to login
    this.switchView("dashboard");
    this.updateTelemetryAndState();
    this.loadApiVersion();
  }

  async loadApiVersion() {
    const el = document.getElementById('sidebar-api-version');
    if (!el) return;
    try {
      const h = await api.getHealth({ quiet: true });
      el.textContent = `${h.version ?? 'n/a'} (${h.environment ?? 'n/a'})`;
    } catch {
      el.textContent = 'unavailable';
    }
  }

  showAuthView(message = '') {
    document.getElementById('app-shell').hidden = true;
    document.getElementById('auth-view').hidden = false;
    document.querySelectorAll('.modal-backdrop').forEach(m => m.classList.remove('active'));
    this.setAuthError(message);
    const pw = document.getElementById('auth-password');
    if (pw) pw.value = '';
    document.getElementById('auth-email')?.focus();
  }

  setAuthError(message) {
    const box = document.getElementById('auth-error');
    if (!box) return;
    box.textContent = message || '';
    box.hidden = !message;
  }

  setAuthMode(mode) {
    this.authMode = mode;
    const isLogin = mode === 'login';
    const loginTab = document.getElementById('auth-tab-login');
    const registerTab = document.getElementById('auth-tab-register');
    loginTab.classList.toggle('active', isLogin);
    registerTab.classList.toggle('active', !isLogin);
    loginTab.setAttribute('aria-selected', String(isLogin));
    registerTab.setAttribute('aria-selected', String(!isLogin));
    document.getElementById('auth-submit-btn').textContent = isLogin ? 'Sign in' : 'Create account';
    document.getElementById('auth-password').setAttribute('autocomplete', isLogin ? 'current-password' : 'new-password');
    document.getElementById('auth-password-hint').hidden = isLogin;
    this.setAuthError('');
  }

  bindAuthUI() {
    this.authMode = 'login';
    document.getElementById('auth-tab-login')?.addEventListener('click', () => this.setAuthMode('login'));
    document.getElementById('auth-tab-register')?.addEventListener('click', () => this.setAuthMode('register'));
    document.getElementById('auth-form')?.addEventListener('submit', (e) => {
      e.preventDefault();
      this.submitAuthForm();
    });
    document.getElementById('logout-btn')?.addEventListener('click', () => this.logout());
    document.getElementById('offline-retry-btn')?.addEventListener('click', () => this.retryConnection());
    const baseEl = document.getElementById('offline-api-base');
    if (baseEl) baseEl.textContent = APP_CONFIG.apiBase;
  }

  async submitAuthForm() {
    const email = document.getElementById('auth-email').value.trim();
    const password = document.getElementById('auth-password').value;
    const submitBtn = document.getElementById('auth-submit-btn');
    if (!email || !password) {
      this.setAuthError('Enter your email and password.');
      return;
    }
    this.setAuthError('');
    submitBtn.disabled = true;
    try {
      if (this.authMode === 'register') {
        await api.register(email, password);
        this.showToast('Account created. Signing you in…', 'success');
      }
      await api.login(email, password);
      document.getElementById('auth-password').value = '';
      await this.enterApp();
    } catch (e) {
      if (e.code === 'NETWORK-UNREACHABLE') {
        this.setAuthError('The backend is unreachable. Check that the API is running and try again.');
      } else if (e.status === 429) {
        this.setAuthError('Too many requests, wait a minute and try again.');
      } else {
        this.setAuthError(`${e.code}: ${e.message}`);
      }
    } finally {
      submitBtn.disabled = false;
    }
  }

  async logout() {
    try {
      await api.logout();
    } catch {
      // Session is cleared locally either way.
    }
    this.evalSuite.reset();
    this.setAuthMode('login');
    this.showAuthView();
    this.showToast('Signed out.', 'success');
  }

  async retryConnection() {
    if (api.currentUser) {
      try {
        await api.me();
        await api.refreshSubjects();
        this.switchView(this.activeView);
      } catch { /* handled by API client */ }
    } else {
      await this.bootstrapSession();
    }
  }

  setOfflineBanner(show) {
    const banner = document.getElementById('backend-offline-banner');
    if (banner) banner.hidden = !show;
  }

  showToast(text, kind = 'info') {
    const container = document.getElementById('toast-container');
    if (!container) return;
    const el = document.createElement('div');
    el.className = `toast ${kind}`;
    el.setAttribute('role', kind === 'error' ? 'alert' : 'status');
    el.textContent = text;
    container.appendChild(el);
    setTimeout(() => el.remove(), 6000);
  }

  renderUserHeader() {
    const user = api.currentUser;
    const emailEl = document.getElementById('header-user-email');
    const roleEl = document.getElementById('header-user-role');
    if (emailEl) emailEl.textContent = user?.email || '';
    if (roleEl) {
      roleEl.textContent = user?.role || '';
      roleEl.className = `role-btn active ${user?.role || ''}`;
    }
  }

  injectIcons() {
    document.querySelectorAll('[data-icon]').forEach(el => {
      const iconName = el.getAttribute('data-icon');
      if (Icons[iconName]) el.innerHTML = Icons[iconName];
    });
  }

  bindEvents() {
    // Nav items click
    document.querySelectorAll('.nav-item').forEach(item => {
      item.addEventListener('click', () => {
        const viewId = item.getAttribute('data-view');
        if (viewId) this.switchView(viewId);
      });
    });

    const onSubmit = (id, handler) => {
      document.getElementById(id)?.addEventListener('submit', (e) => {
        e.preventDefault();
        handler();
      });
    };
    onSubmit('thr-eval-form', () => this.runThresholdEvaluation());
    onSubmit('thr-history-filters', () => this.loadThresholdHistory());
    onSubmit('sg-audit-form', () => this.runSubgroupAudit());
    onSubmit('sg-history-filters', () => this.loadSubgroupHistory());
    onSubmit('dash-history-filters', () => this.loadDashboardHistory());
    onSubmit('confirm-form', () => this.submitConfirmDialog());
    onSubmit('deletion-verify-form', () => this.verifyDeletionReceipt());
    onSubmit('delete-form', () => this.submitDeleteDialog());
    onSubmit('policy-form', () => this.reviewPolicyChanges());
    onSubmit('audit-filter-form', () => this.renderAuditPage());
    onSubmit('report-form', () => this.previewJsonReport());

    document.getElementById('delete-typed-code')?.addEventListener('input', (e) => {
      document.getElementById('delete-submit').disabled = e.target.value !== this.deleteTarget?.subject_code;
    });
    document.getElementById('audit-filter-event')?.addEventListener('input', () => this.renderAuditPage());
    document.getElementById('audit-page-size')?.addEventListener('change', () => this.loadAuditEvents('first'));
    [['audit-first', 'first'], ['audit-prev', 'prev'], ['audit-next', 'next'], ['audit-latest', 'latest']]
      .forEach(([id, dir]) => document.getElementById(id)?.addEventListener('click', () => this.loadAuditEvents(dir)));
    document.getElementById('deletion-prev')?.addEventListener('click', () => this.loadDeletionHistory(-1));
    document.getElementById('deletion-next')?.addEventListener('click', () => this.loadDeletionHistory(1));
    document.getElementById('users-prev')?.addEventListener('click', () => this.loadUsers(-1));
    document.getElementById('users-next')?.addEventListener('click', () => this.loadUsers(1));

    // Modal close buttons
    document.querySelectorAll('.modal-close-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.modal-backdrop').forEach(m => m.classList.remove('active'));
      });
    });

    // Dropzone drag and drop
    const dropzone = document.getElementById('image-upload-dropzone');
    const fileInput = document.getElementById('hidden-file-input');
    if (dropzone && fileInput) {
      dropzone.addEventListener('dragover', (e) => {
        e.preventDefault();
        dropzone.classList.add('dragover');
      });
      dropzone.addEventListener('dragleave', () => {
        dropzone.classList.remove('dragover');
      });
      dropzone.addEventListener('drop', (e) => {
        e.preventDefault();
        dropzone.classList.remove('dragover');
        if (e.dataTransfer.files && e.dataTransfer.files[0]) {
          this.handleFileSelect({ target: { files: e.dataTransfer.files } });
        }
      });
      fileInput.addEventListener('change', (e) => {
        this.handleFileSelect(e);
        e.target.value = ''; // allow re-uploading the same file
      });
      dropzone.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          fileInput.click();
        }
      });
    }

    document.getElementById('embed-subject-select')?.addEventListener('change', (e) => {
      this.embedSubjectId = e.target.value || null;
      this.renderEmbeddingsView();
    });
    document.getElementById('liveness-run-btn')?.addEventListener('click', () => this.runLivenessCheck());
  }

  // Hide controls the server-provided role may not use (task file 0.2 role matrix).
  updateRolePermissionsUI() {
    document.querySelectorAll('[data-perm]').forEach(el => {
      el.classList.toggle('perm-hidden', !api.can(el.getAttribute('data-perm')));
    });
    const restrictedBadge = document.getElementById('restricted-view-banner');
    if (restrictedBadge) {
      restrictedBadge.style.display = api.currentUser?.role === APP_CONFIG.roles.AUDITOR ? "block" : "none";
    }
  }

  switchView(viewId) {
    const navItem = document.querySelector(`.nav-item[data-view="${viewId}"]`);
    if (navItem?.classList.contains('perm-hidden')) viewId = "dashboard";
    this.activeView = viewId;
    document.querySelectorAll('.nav-item').forEach(el => {
      const active = el.getAttribute('data-view') === viewId;
      el.classList.toggle('active', active);
      if (active) el.setAttribute('aria-current', 'page'); else el.removeAttribute('aria-current');
    });
    document.querySelectorAll('.view-section').forEach(el => {
      el.classList.toggle('active', el.id === `view-${viewId}`);
    });

    // Refresh view specific components
    switch (viewId) {
      case "dashboard": this.renderDashboard(); break;
      case "dataset": this.renderDatasetView(); break;
      case "embeddings": this.renderEmbeddingsView(); break;
      case "threshold": this.renderThresholdView(); break;
      case "subgroups": this.renderSubgroupsView(); break;
      case "liveness": this.renderLivenessView(); break;
      case "deletion": this.renderDeletionView(); break;
      case "evaluation": this.renderEvaluationView(); break;
      case "audit": this.renderAuditView(); break;
      case "reports": this.renderReportsView(); break;
      case "policy": this.renderPolicyView(); break;
      case "users": this.renderUsersView(); break;
    }
  }

  updateTelemetryAndState() {
    // Update Telemetry Header Status
    const backendStatusEl = document.getElementById('backend-status-pill');
    if (backendStatusEl) {
      if (api.isBackendOnline === null) {
        backendStatusEl.innerHTML = `<span class="status-dot warning"></span> Backend API: checking…`;
      } else if (api.isBackendOnline) {
        backendStatusEl.innerHTML = `<span class="status-dot active"></span> Backend API: Online`;
      } else {
        backendStatusEl.innerHTML = `<span class="status-dot danger"></span> Backend API: Unreachable`;
      }
    }

    const configHashEl = document.getElementById('config-hash-pill');
    if (configHashEl) {
      configHashEl.innerText = this.policy ? `v${this.policy.version} · ${shortHash(this.policy.config_hash, 12)}` : '–';
      configHashEl.title = this.policy?.config_hash ?? '';
    }

    const st = this.auditStatus;
    const chainPill = document.getElementById('audit-chain-pill');
    if (chainPill) {
      if (!api.can('audit.read')) {
        chainPill.innerHTML = `<span class="status-dot"></span> Audit chain: admin/auditor only`;
      } else if (!st) {
        chainPill.innerHTML = `<span class="status-dot warning"></span> Audit chain: not checked`;
      } else if (st.chain_ok) {
        chainPill.innerHTML = `<span class="status-dot active"></span> Chain OK (${escapeHtml(st.entries)} entries)`;
      } else {
        chainPill.innerHTML = `<span class="status-dot danger"></span> Chain BROKEN at seq #${escapeHtml(st.broken_at)}`;
      }
    }

    // Update Sidebar Badges
    const subBadge = document.getElementById('sidebar-subject-count');
    if (subBadge) subBadge.innerText = api.localSubjects.length;

    const auditBadge = document.getElementById('sidebar-audit-count');
    if (auditBadge) auditBadge.innerText = st ? st.entries : '–';

    // PASS count over the cases actually run in this session (real API answers only).
    const evalBadge = document.getElementById('sidebar-eval-count');
    if (evalBadge) {
      const runs = this.evalSuite.exportRecords();
      evalBadge.innerText = runs.length ? `${runs.filter(r => r.status === 'PASS').length}/${runs.length}` : '–';
    }
  }

  // --- View 1: Dashboard Overview ---
  renderDashboard() {
    this.loadSubjectCounts();
    this.loadDashboardAudit();

    this.loadPolicy();
    this.loadLatestResults();
    this.loadDashboardHistory();
  }

  // Dashboard subject cards: the server's `total` per consent status ('–' when unavailable).
  async loadSubjectCounts() {
    const show = async (elId, status) => {
      const el = document.getElementById(elId);
      if (!el) return;
      try {
        el.innerText = await api.countSubjects(status, { quiet: true });
      } catch {
        el.innerText = '–';
      }
    };
    await Promise.all([show('dash-stat-subjects', 'granted'), show('dash-stat-withdrawn', 'withdrawn')]);
  }

  // Dashboard audit cards: GET /audit/verify, then the last 5 events (admin/auditor only).
  async loadDashboardAudit() {
    const dAudit = document.getElementById('dash-stat-audit');
    const dChain = document.getElementById('dash-stat-chain');
    const recentBox = document.getElementById('dash-recent-audit');
    if (!api.can('audit.read')) {
      if (dAudit) dAudit.innerText = '–';
      if (dChain) { dChain.innerText = '–'; dChain.style.color = ''; }
      if (recentBox) recentBox.innerHTML = `<div style="font-size:12px; color:#64748B;">The audit log is visible to admin and auditor accounts only.</div>`;
      return;
    }
    const st = await this.refreshAuditStatus();
    if (!st) {
      if (dAudit) dAudit.innerText = '–';
      if (dChain) { dChain.innerText = '–'; dChain.style.color = ''; }
      if (recentBox) recentBox.innerHTML = `<div style="font-size:12px; color:#FCA5A5;">Could not load the audit log.</div>`;
      return;
    }
    if (dAudit) dAudit.innerText = st.entries;
    if (dChain) {
      dChain.innerText = st.chain_ok ? "INTACT" : `BROKEN @ #${st.broken_at}`;
      dChain.style.color = st.chain_ok ? "var(--accent-emerald)" : "var(--accent-crimson)";
    }
    if (!recentBox) return;
    try {
      const events = await api.getAuditEvents({ limit: 5, after_seq: Math.max(0, st.entries - 5) }, { quiet: true });
      recentBox.innerHTML = events.length === 0
        ? `<div style="font-size:12px; color:#64748B;">No events yet.</div>`
        : [...events].reverse().map(e => `
          <div style="display:flex; justify-content:space-between; align-items:center; padding:8px 0; border-bottom:1px solid var(--border-subtle); font-size:12px;">
            <div>
              <span class="badge badge-info" style="font-size:10px;">SEQ #${escapeHtml(e.seq)}</span>
              <strong style="margin-left:6px; color:#F1F5F9;">${escapeHtml(e.event)}</strong>
            </div>
            <span style="font-family:var(--font-mono); font-size:11px; color:#64748B;">${escapeHtml(fmtTime(e.created_at))}</span>
          </div>`).join('');
    } catch (e) {
      recentBox.innerHTML = `<div style="font-size:12px; color:#FCA5A5;">${escapeHtml(describeApiError(e))}</div>`;
    }
  }

  async refreshAuditStatus() {
    if (!api.can('audit.read')) return null;
    try {
      this.auditStatus = await api.verifyAudit({ quiet: true });
    } catch {
      this.auditStatus = null;
    }
    this.updateTelemetryAndState();
    return this.auditStatus;
  }

  // --- Shared: active threshold policy (dashboard, header pill, threshold view) ---
  async loadPolicy() {
    try {
      this.policy = await api.getThresholdPolicy({ quiet: true });
    } catch (e) {
      this.policy = null;
      const msg = escapeHtml(describeApiError(e));
      ['dash-policy-box', 'thr-policy-box'].forEach(id => {
        const el = document.getElementById(id);
        if (el) el.innerHTML = `<span style="color:#FCA5A5;">${msg}</span>`;
      });
      this.updateTelemetryAndState();
      return null;
    }
    const p = this.policy;
    const html = `
      <dl class="decision-grid">
        <dt>version</dt><dd>${fmtNum(p.version)}</dd>
        <dt>match_threshold</dt><dd>${fmtNum(p.match_threshold)}</dd>
        <dt>target_far</dt><dd>${fmtPct(p.target_far)} (${fmtNum(p.target_far)})</dd>
        <dt>config_hash</dt><dd>${escapeHtml(p.config_hash)}</dd>
        <dt>changed</dt><dd>${escapeHtml(fmtTime(p.created_at))}${p.source_run_id ? ` · from run ${escapeHtml(shortHash(p.source_run_id, 8))}` : ''}</dd>
        <dt>reason</dt><dd>${p.reason ? escapeHtml(p.reason) : '<span style="color:#64748B;">initial policy</span>'}</dd>
      </dl>`;
    ['dash-policy-box', 'thr-policy-box'].forEach(id => {
      const el = document.getElementById(id);
      if (el) el.innerHTML = html;
    });
    const tag = document.getElementById('thr-policy-version');
    if (tag) tag.textContent = `v${p.version}`;
    this.updateTelemetryAndState();
    return p;
  }

  /**
   * Explainability block used for every FR-3 / FR-4 result: status, severity, confidence,
   * rules (with the server's reason), reasons, recommended action, policy/config, model.
   */
  renderDecisionPanel(r) {
    const ruleDetails = (r.rules && r.rules.length)
      ? r.rules.map(x => `<li>${severityBadge(x.severity)} <strong>${escapeHtml(x.rule)}</strong> — ${escapeHtml(x.reason)}</li>`).join('')
      : (r.rules_fired || []).map(x => `<li><strong>${escapeHtml(x)}</strong></li>`).join('');
    return `
      <div class="explain-box ${r.status === 'completed' ? 'success' : 'danger'}">
        <div style="display:flex; flex-wrap:wrap; gap:6px; align-items:center;">
          ${statusBadge(r.status)} ${severityBadge(r.severity)}
          <span class="badge badge-neutral">confidence: ${r.confidence == null ? 'n/a' : escapeHtml(r.confidence)}</span>
        </div>
        <div style="margin-top:8px; font-size:12px; color:#CBD5E1;"><strong>Recommended action:</strong> ${escapeHtml(r.recommended_action || 'n/a')}</div>
        <div style="margin-top:8px; font-size:12px; color:#94A3B8;"><strong>Rules fired:</strong></div>
        ${ruleDetails ? `<ul class="rule-list">${ruleDetails}</ul>` : `<div style="font-size:12px; color:#64748B;">none</div>`}
        <details style="margin-top:6px;">
          <summary style="cursor:pointer; font-size:12px; color:#94A3B8;">Reasons (${(r.reasons || []).length})</summary>
          <ul class="reason-list">${(r.reasons || []).map(x => `<li>${escapeHtml(x)}</li>`).join('')}</ul>
        </details>
        <dl class="decision-grid">
          <dt>run_id</dt><dd>${escapeHtml(r.run_id)}</dd>
          <dt>model</dt><dd>${escapeHtml(r.model_name)} ${escapeHtml(r.model_version ?? '')}</dd>
          <dt>policy_version</dt><dd>${fmtNum(r.policy_version)}</dd>
          <dt>config_hash</dt><dd>${escapeHtml(r.config_hash ?? 'n/a')}</dd>
          <dt>created_at</dt><dd>${escapeHtml(fmtTime(r.created_at))}</dd>
        </dl>
      </div>`;
  }

  async loadLatestResults() {
    const load = async (elId, listFn, detailFn) => {
      const el = document.getElementById(elId);
      if (!el) return;
      try {
        const list = await listFn({ limit: 1 }, { quiet: true });
        const first = list?.items?.[0];
        if (!first) {
          el.innerHTML = `<span style="color:#64748B;">No runs yet.</span>`;
          return;
        }
        el.innerHTML = this.renderDecisionPanel(await detailFn(first.run_id, { quiet: true }));
      } catch (e) {
        el.innerHTML = `<span style="color:#FCA5A5;">${escapeHtml(describeApiError(e))}</span>`;
      }
    };
    await Promise.all([
      load('dash-latest-threshold', (p, o) => api.listThresholdRuns(p, o), (id, o) => api.getThresholdRun(id, o)),
      load('dash-latest-subgroup', (p, o) => api.listSubgroupRuns(p, o), (id, o) => api.getSubgroupRun(id, o))
    ]);
  }

  async loadDashboardHistory() {
    const tbody = document.getElementById('dash-history-body');
    if (!tbody) return;
    const type = document.getElementById('dash-filter-type').value;
    const params = {
      status: document.getElementById('dash-filter-status').value,
      model_name: document.getElementById('dash-filter-model').value.trim(),
      limit: 50
    };
    tbody.innerHTML = `<tr><td colspan="8" style="text-align:center; color:#64748B;">Loading…</td></tr>`;
    try {
      const [thr, sg] = await Promise.all([
        type === 'subgroups' ? { items: [] } : api.listThresholdRuns(params, { quiet: true }),
        type === 'threshold' ? { items: [] } : api.listSubgroupRuns(params, { quiet: true })
      ]);
      const rows = [
        ...thr.items.map(r => ({ ...r, kind: 'threshold' })),
        ...sg.items.map(r => ({ ...r, kind: 'subgroups' }))
      ].sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));
      if (rows.length === 0) {
        tbody.innerHTML = `<tr><td colspan="8" style="text-align:center; color:#64748B;">No runs match these filters.</td></tr>`;
        return;
      }
      tbody.innerHTML = rows.map(r => `
        <tr>
          <td style="font-size:11px;">${escapeHtml(fmtTime(r.created_at))}</td>
          <td>${r.kind === 'threshold' ? 'Threshold' : 'Subgroup audit'}</td>
          <td style="font-family:var(--font-mono); font-size:11px;">${escapeHtml(r.model_name)} ${escapeHtml(r.model_version)}</td>
          <td>${statusBadge(r.status)}</td>
          <td>${severityBadge(r.severity)}</td>
          <td>${r.policy_version == null ? 'n/a' : `v${escapeHtml(r.policy_version)}`}</td>
          <td>${rulesBadges(r.rules_fired)}</td>
          <td style="white-space:nowrap;">
            <button type="button" class="btn btn-secondary btn-sm" data-kind="${r.kind}" data-run="${escapeHtml(r.run_id)}"
              onclick="window.app.toggleHistoryDetail(this)">Details</button>
            <button type="button" class="btn btn-secondary btn-sm" data-kind="${r.kind}" data-run="${escapeHtml(r.run_id)}"
              onclick="window.app.openRun(this.dataset.kind, this.dataset.run)">Open</button>
          </td>
        </tr>`).join('');
    } catch (e) {
      tbody.innerHTML = `<tr><td colspan="8" style="color:#FCA5A5;">${escapeHtml(describeApiError(e))}</td></tr>`;
    }
  }

  // Expand a history row with the run's full evidence (GET /…/runs/{id}).
  async toggleHistoryDetail(button) {
    const row = button.closest('tr');
    const next = row.nextElementSibling;
    if (next?.classList.contains('history-detail-row')) {
      next.remove();
      button.textContent = 'Details';
      return;
    }
    const detailRow = document.createElement('tr');
    detailRow.className = 'history-detail-row';
    const cols = row.children.length;
    detailRow.innerHTML = `<td colspan="${cols}" style="color:#64748B;">Loading…</td>`;
    row.after(detailRow);
    button.textContent = 'Hide';
    try {
      const { kind, run } = button.dataset;
      const result = kind === 'threshold'
        ? await api.getThresholdRun(run, { quiet: true })
        : await api.getSubgroupRun(run, { quiet: true });
      detailRow.innerHTML = `<td colspan="${cols}">${this.renderDecisionPanel(result)}</td>`;
    } catch (e) {
      detailRow.innerHTML = `<td colspan="${cols}" style="color:#FCA5A5;">${escapeHtml(describeApiError(e))}</td>`;
    }
  }

  async openRun(kind, runId) {
    this.switchView(kind === 'threshold' ? 'threshold' : 'subgroups');
    try {
      if (kind === 'threshold') {
        this.showThresholdResult(await api.getThresholdRun(runId, { quiet: true }));
      } else {
        this.showSubgroupResult(await api.getSubgroupRun(runId, { quiet: true }));
      }
    } catch (e) {
      this.showToast(describeApiError(e), 'error');
    }
  }

  // --- View 2: Consented Dataset Management (FR-1) ---
  renderDatasetView() {
    this.populateSubjectSelect(document.getElementById('upload-subject-select'), { includeWithdrawn: true });
    const tbody = document.getElementById('dataset-table-body');
    if (!tbody) return;

    if (api.localSubjects.length === 0) {
      tbody.innerHTML = `<tr><td colspan="6" style="text-align:center; color:#64748B;">
        ${api.isBackendOnline === false ? 'Backend unreachable - no data.' : 'No subjects registered yet.'}
      </td></tr>`;
      return;
    }
    const canWrite = api.can('subject.write');
    tbody.innerHTML = api.localSubjects.map(s => `
      <tr>
        <td><span class="hash-pill">${escapeHtml(s.subject_code)}</span></td>
        <td>
          <span class="badge ${s.consent_status === 'granted' ? 'badge-success' : 'badge-danger'}">
            ${escapeHtml(String(s.consent_status).toUpperCase())}
          </span>
        </td>
        <td style="font-family:var(--font-mono);">${escapeHtml(s.consent_date)}</td>
        <td><span class="badge badge-neutral">${escapeHtml(s.purpose)}</span></td>
        <td>${escapeHtml(s.group_label || s.group)}</td>
        <td>
          ${s.consent_status !== 'granted'
            ? `<span style="font-size:11px; color:#64748B;">Withdrawn</span>`
            : canWrite
              ? `<button class="btn btn-danger btn-sm" data-subject-id="${escapeHtml(s.id)}" onclick="window.app.triggerWithdrawConsent(this.dataset.subjectId)">Withdraw</button>`
              : `<span style="font-size:11px; color:#64748B;">Read-only</span>`
          }
        </td>
      </tr>
    `).join('');
  }

  // Fill a <select> with subjects from the API, keeping the current choice when possible.
  populateSubjectSelect(select, { includeWithdrawn = false, selected = null } = {}) {
    if (!select) return null;
    const previous = selected ?? select.value;
    const subjects = api.localSubjects.filter(s => includeWithdrawn || s.consent_status === 'granted');
    if (subjects.length === 0) {
      select.innerHTML = `<option value="">No subjects available</option>`;
      select.disabled = true;
      return null;
    }
    select.disabled = false;
    select.innerHTML = subjects.map(s => {
      const flag = s.consent_status === 'granted' ? '' : ` - consent ${s.consent_status}`;
      return `<option value="${escapeHtml(s.id)}">${escapeHtml(s.subject_code)} (${escapeHtml(s.group)}, ${Number(s.image_count) || 0} img)${escapeHtml(flag)}</option>`;
    }).join('');
    if (subjects.some(s => s.id === previous)) select.value = previous;
    return select.value || null;
  }

  // --- View 3: Biometric Embeddings (FR-2) ---
  async renderEmbeddingsView() {
    const select = document.getElementById('embed-subject-select');
    const tbody = document.getElementById('embed-images-body');
    if (!select || !tbody) return;

    this.embedSubjectId = this.populateSubjectSelect(select, {
      includeWithdrawn: true,
      selected: this.embedSubjectId
    });
    if (!this.embedSubjectId) {
      tbody.innerHTML = `<tr><td colspan="6" style="text-align:center; color:#64748B;">
        ${api.isBackendOnline === false ? 'Backend unreachable - no data.' : 'Register a subject and upload an image first.'}
      </td></tr>`;
      return;
    }

    const subjectId = this.embedSubjectId;
    tbody.innerHTML = `<tr><td colspan="6" style="text-align:center; color:#64748B;">Loading images…</td></tr>`;
    let images;
    try {
      images = await api.listSubjectImages(subjectId, { quiet: true });
    } catch (e) {
      if (subjectId !== this.embedSubjectId) return;
      tbody.innerHTML = `<tr><td colspan="6" style="color:#FCA5A5;">${escapeHtml(describeApiError(e))}</td></tr>`;
      return;
    }
    if (subjectId !== this.embedSubjectId) return; // selection changed while loading

    if (images.length === 0) {
      tbody.innerHTML = `<tr><td colspan="6" style="text-align:center; color:#64748B;">No images stored for this subject.</td></tr>`;
      return;
    }

    const canEmbed = api.can('subject.write');
    tbody.innerHTML = images.map(img => {
      const meta = this.embeddingMeta.get(img.id);
      const err = this.embedErrors.get(img.id);
      let status;
      if (err) {
        status = `<span class="badge badge-danger">FAILED</span><div style="font-size:11px; color:#FCA5A5; margin-top:4px;">${escapeHtml(err)}</div>`;
      } else if (meta) {
        status = `<span class="badge badge-success">RE-EXTRACTED</span><div style="font-size:11px; color:#64748B; margin-top:4px;">${escapeHtml(fmtTime(meta.created_at))}</div>`;
      } else {
        status = `<span class="badge badge-info">STORED AT UPLOAD</span>`;
      }
      let model = `<span style="font-size:11px; color:#64748B;">Not reported by upload</span>`;
      if (meta) {
        const fallback = meta.model_name === 'pixel-descriptor-fallback';
        model = `
          <div style="font-family:var(--font-mono); font-size:11px;">${escapeHtml(meta.model_name)} <span style="color:#64748B;">v${escapeHtml(meta.model_version)}</span></div>
          <div style="font-size:11px; color:#64748B;">${escapeHtml(meta.vector_dim)}-d vector</div>
          ${fallback ? `<div style="font-size:11px; color:var(--accent-amber);">Synthetic fallback descriptor - not a biometric model.</div>` : ''}
          ${this.renderVectorPreview(meta)}`;
      }
      const action = canEmbed
        ? `<button class="btn btn-secondary btn-sm" data-image-id="${escapeHtml(img.id)}" onclick="window.app.embedImage(this.dataset.imageId, this)">Extract embedding</button>`
        : `<span style="font-size:11px; color:#64748B;">Read-only</span>`;
      return `
        <tr>
          <td>
            <div style="font-size:12px;">${escapeHtml(img.original_filename)}</div>
            <div style="font-size:11px; color:#64748B;">${escapeHtml(fmtTime(img.created_at))}</div>
          </td>
          <td style="font-family:var(--font-mono); font-size:11px;">${escapeHtml(String(img.detected_type).toUpperCase())} • ${escapeHtml(img.width)}×${escapeHtml(img.height)}</td>
          <td style="font-family:var(--font-mono); font-size:10px; color:var(--accent-cyan);" title="${escapeHtml(img.clean_hash)}">${escapeHtml(shortHash(img.clean_hash))}</td>
          <td>${status}</td>
          <td>${model}</td>
          <td>${action}</td>
        </tr>`;
    }).join('');
  }

  /**
   * The server returns vector values ONLY for the synthetic fallback descriptor.
   * Real face embeddings are never sent to the browser, so for them we say so.
   */
  renderVectorPreview(meta) {
    const values = Array.isArray(meta.vector_preview) ? meta.vector_preview : null;
    if (!values || values.length === 0) {
      return `<div style="font-size:11px; color:#64748B; margin-top:4px;">Vector stays encrypted on the server (not shown).</div>`;
    }
    const fmt = (v) => Number(v).toFixed(4);
    const head = values.slice(0, 8).map(fmt).join(', ');
    const all = values.map(fmt).join(', ');
    const norm = meta.vector_l2_norm != null ? ` · L2 norm ${escapeHtml(fmt(meta.vector_l2_norm))}` : '';
    return `
      <details style="margin-top:6px;">
        <summary style="cursor:pointer; font-size:11px; color:var(--accent-cyan);">Show vector (${escapeHtml(values.length)}-d${norm})</summary>
        <div style="font-family:var(--font-mono); font-size:10px; color:#94A3B8; margin-top:4px; max-width:420px; word-break:break-word;">
          <div>First 8: [${escapeHtml(head)}, …]</div>
          <div style="margin-top:4px;">All ${escapeHtml(values.length)} values: [${escapeHtml(all)}]</div>
        </div>
      </details>`;
  }

  async embedImage(imageId, button) {
    const subjectId = this.embedSubjectId;
    if (!subjectId || !imageId) return;
    if (button) {
      button.disabled = true;
      button.textContent = 'Extracting…';
    }
    const box = document.getElementById('embed-status-box');
    try {
      const meta = await api.embedSubjectImage(subjectId, imageId, { quiet: true });
      this.embeddingMeta.set(imageId, meta);
      this.embedErrors.delete(imageId);
      if (box) {
        box.className = 'explain-box success';
        const shown = Array.isArray(meta.vector_preview) && meta.vector_preview.length > 0
          ? ' Expand "Show vector" in the row to see its values.'
          : '';
        box.textContent = `Embedding extracted with ${meta.model_name} v${meta.model_version} (${meta.vector_dim}-d) and stored encrypted.${shown}`;
        box.hidden = false;
      }
    } catch (e) {
      const text = describeApiError(e);
      this.embedErrors.set(imageId, text);
      if (box) {
        box.className = 'explain-box danger';
        box.textContent = `Embedding failed - ${text}`;
        box.hidden = false;
      }
    }
    await this.renderEmbeddingsView();
  }

  // --- View 4: Threshold Tuning & ROC (FR-3) ---
  renderThresholdView() {
    this.loadPolicy();
    this.loadThresholdHistory();
    if (this.thresholdResult) this.showThresholdResult(this.thresholdResult);
  }

  async runThresholdEvaluation() {
    const form = document.getElementById('thr-eval-form');
    if (!form.reportValidity()) return;
    const errorBox = document.getElementById('thr-error-box');
    const button = document.getElementById('thr-run-btn');
    const body = {
      model_name: document.getElementById('thr-model-name').value.trim(),
      threshold_steps: Number(document.getElementById('thr-steps').value) || 50
    };
    const version = document.getElementById('thr-model-version').value.trim();
    if (version) body.model_version = version;
    const targetFar = document.getElementById('thr-target-far').value;
    if (targetFar !== '') body.target_far = Number(targetFar);

    errorBox.hidden = true;
    button.disabled = true;
    button.textContent = 'Running…';
    try {
      const result = await api.evaluateThreshold(body, { quiet: true });
      this.showThresholdResult(result);
      this.loadThresholdHistory();
    } catch (e) {
      errorBox.textContent = `Evaluation failed - ${describeApiError(e)}`;
      errorBox.hidden = false;
    } finally {
      button.disabled = false;
      button.textContent = 'Run evaluation';
    }
  }

  showThresholdResult(r) {
    this.thresholdResult = r;
    document.getElementById('thr-error-box').hidden = true;
    document.getElementById('thr-result').hidden = false;
    document.getElementById('thr-result-id').textContent = shortHash(r.run_id, 12);

    const opRow = (label, op) => op ? `
      <tr>
        <td><strong>${label}</strong></td>
        <td style="font-family:var(--font-mono);">${fmtNum(op.threshold)}</td>
        <td>${fmtPct(op.far)} <span style="font-size:11px; color:#64748B;">${fmtCi(op.far_ci95)}</span></td>
        <td>${fmtPct(op.frr)} <span style="font-size:11px; color:#64748B;">${fmtCi(op.frr_ci95)}</span></td>
        <td style="font-family:var(--font-mono);">${fmtNum(op.false_accepts)} / ${fmtNum(op.impostor_pairs)}</td>
        <td style="font-family:var(--font-mono);">${fmtNum(op.false_rejects)} / ${fmtNum(op.genuine_pairs)}</td>
      </tr>` : `<tr><td colspan="6">${label}: not reported</td></tr>`;
    document.getElementById('thr-ops-body').innerHTML =
      opRow('Active (policy)', r.active) + opRow('Recommended', r.recommended);

    const band = Array.isArray(r.target_band) && r.target_band.length === 2 ? `[${r.target_band[0]}, ${r.target_band[1]}]` : 'n/a';
    document.getElementById('thr-ops-meta').innerHTML = `
      <strong>EER:</strong> ${fmtPct(r.eer)} at threshold ${fmtNum(r.eer_threshold)} ·
      <strong>Target FAR:</strong> ${fmtPct(r.target_far)} —
      ${r.target_met === true ? '<span style="color:var(--accent-emerald);">met</span>' : r.target_met === false ? '<span style="color:var(--accent-crimson);">not met</span>' : 'n/a'} ·
      <strong>Target band:</strong> ${band} ·
      <strong>Pairs:</strong> ${fmtNum(r.total_genuine_pairs)} genuine / ${fmtNum(r.total_impostor_pairs)} impostor`;

    document.getElementById('thr-decision').innerHTML = this.renderDecisionPanel(r);

    // Charts are drawn after the section is visible so the canvas has a size.
    requestAnimationFrame(() => {
      const markers = { active: r.active, recommended: r.recommended, eer: r.eer, eerThreshold: r.eer_threshold };
      renderThresholdCurve(document.getElementById('threshold-roc-canvas'), r.roc_curve, markers);
      renderDetCurve(document.getElementById('threshold-det-canvas'), r.roc_curve, markers);
    });
  }

  async loadThresholdHistory() {
    const tbody = document.getElementById('thr-history-body');
    if (!tbody) return;
    const params = {
      status: document.getElementById('thr-filter-status').value,
      model_name: document.getElementById('thr-filter-model').value.trim(),
      limit: 50
    };
    try {
      const data = await api.listThresholdRuns(params, { quiet: true });
      tbody.innerHTML = data.items.length === 0
        ? `<tr><td colspan="11" style="text-align:center; color:#64748B;">No runs match these filters.</td></tr>`
        : data.items.map(r => `
          <tr>
            <td style="font-size:11px;">${escapeHtml(fmtTime(r.created_at))}</td>
            <td style="font-family:var(--font-mono); font-size:11px;">${escapeHtml(r.model_name)} ${escapeHtml(r.model_version)}</td>
            <td>${statusBadge(r.status)} ${severityBadge(r.severity)}</td>
            <td>${r.policy_version == null ? 'n/a' : `v${escapeHtml(r.policy_version)}`}</td>
            <td style="font-family:var(--font-mono);">${fmtNum(r.active_threshold)}</td>
            <td style="font-family:var(--font-mono);">${fmtNum(r.recommended_threshold)}</td>
            <td>${fmtPct(r.far_at_active)}</td>
            <td>${fmtPct(r.frr_at_active)}</td>
            <td>${fmtPct(r.eer)}</td>
            <td>${rulesBadges(r.rules_fired)}</td>
            <td><button type="button" class="btn btn-secondary btn-sm" data-run="${escapeHtml(r.run_id)}"
                  onclick="window.app.openRun('threshold', this.dataset.run)">Open</button></td>
          </tr>`).join('');
    } catch (e) {
      tbody.innerHTML = `<tr><td colspan="11" style="color:#FCA5A5;">${escapeHtml(describeApiError(e))}</td></tr>`;
    }
  }

  // --- Confirmation dialog for high-impact actions: sends confirm:true + a required reason ---
  openConfirmDialog({ title, bodyHtml, fieldsHtml = '', extraLabel = null, confirmLabel = 'Confirm', onConfirm }) {
    document.getElementById('confirm-title').textContent = title;
    document.getElementById('confirm-body').innerHTML = bodyHtml;
    document.getElementById('confirm-fields').innerHTML = fieldsHtml;
    document.getElementById('confirm-reason').value = '';
    document.getElementById('confirm-check').checked = false;
    document.getElementById('confirm-extra').checked = false;
    document.getElementById('confirm-extra-group').hidden = !extraLabel;
    document.getElementById('confirm-extra-label').textContent = extraLabel || '';
    document.getElementById('confirm-error').hidden = true;
    document.getElementById('confirm-submit').textContent = confirmLabel;
    this.confirmHandler = onConfirm;
    document.getElementById('modal-confirm').classList.add('active');
    document.getElementById('confirm-reason').focus();
  }

  async submitConfirmDialog() {
    const errBox = document.getElementById('confirm-error');
    const reason = document.getElementById('confirm-reason').value.trim();
    const showError = (text) => { errBox.textContent = text; errBox.hidden = false; };
    errBox.hidden = true;
    if (!REASON_RE.test(reason)) return showError('Enter a reason of 5 to 500 characters (no line breaks).');
    if (!document.getElementById('confirm-check').checked) return showError('Tick the confirmation box to continue.');
    if (!this.confirmHandler) return;

    const submit = document.getElementById('confirm-submit');
    submit.disabled = true;
    try {
      await this.confirmHandler({ reason, extra: document.getElementById('confirm-extra').checked });
      document.getElementById('modal-confirm').classList.remove('active');
      this.confirmHandler = null;
    } catch (e) {
      // keep the dialog open; ApiErrors get the standard text, local checks their own message
      showError(e?.name === 'ApiError' ? describeApiError(e) : (e?.message || 'Unexpected error in the page.'));
    } finally {
      submit.disabled = false;
    }
  }

  async openPolicyChangeDialog() {
    const policy = await this.loadPolicy();
    if (!policy) return;
    this.openConfirmDialog({
      title: 'Change threshold policy',
      bodyHtml: `Current policy <strong>v${escapeHtml(policy.version)}</strong>: threshold <strong>${escapeHtml(policy.match_threshold)}</strong>,
        target FAR <strong>${escapeHtml(policy.target_far)}</strong>. Leave a field unchanged to keep it.
        The change is versioned and written to the audit log.`,
      fieldsHtml: `
        <div class="form-group">
          <label class="form-label" for="confirm-new-threshold">New match threshold (-1.0 to 1.0)</label>
          <input type="number" class="form-input" id="confirm-new-threshold" min="-1" max="1" step="0.0001" value="${escapeHtml(policy.match_threshold)}">
        </div>
        <div class="form-group">
          <label class="form-label" for="confirm-new-far">New target FAR (0.0001 to 0.5)</label>
          <input type="number" class="form-input" id="confirm-new-far" min="0.0001" max="0.5" step="0.0001" value="${escapeHtml(policy.target_far)}">
        </div>`,
      confirmLabel: 'Change policy',
      onConfirm: async ({ reason }) => {
        const body = { reason, confirm: true, expected_version: policy.version };
        const thr = document.getElementById('confirm-new-threshold').value;
        const far = document.getElementById('confirm-new-far').value;
        if (thr !== '' && Number(thr) !== policy.match_threshold) body.match_threshold = Number(thr);
        if (far !== '' && Number(far) !== policy.target_far) body.target_far = Number(far);
        if (body.match_threshold === undefined && body.target_far === undefined) {
          throw new Error('Change the threshold or the target FAR first.');
        }
        const res = await api.updateThresholdPolicy(body, { quiet: true });
        this.showToast(res.changed ? `Policy updated to v${res.policy.version}.` : 'No change was needed.', 'success');
        await this.loadPolicy();
      }
    });
  }

  async openApplyRunDialog() {
    const r = this.thresholdResult;
    if (!r) return;
    const policy = await this.loadPolicy();
    if (!policy) return;
    const lowConfidence = (r.rules_fired || []).includes('THR-LOW-CONFIDENCE');
    this.openConfirmDialog({
      title: 'Apply recommended threshold',
      bodyHtml: `Set the active threshold from <strong>${escapeHtml(policy.match_threshold)}</strong> (policy v${escapeHtml(policy.version)})
        to the recommendation <strong>${escapeHtml(r.recommended?.threshold ?? r.operating_threshold)}</strong> from run
        <code>${escapeHtml(shortHash(r.run_id, 12))}</code>. The server refuses this if the run did not meet its target FAR
        or was made under a different target FAR.`,
      extraLabel: lowConfidence ? 'I acknowledge this recommendation is low-confidence (THR-LOW-CONFIDENCE).' : null,
      confirmLabel: 'Apply threshold',
      onConfirm: async ({ reason, extra }) => {
        const res = await api.applyThresholdRun(r.run_id, {
          reason,
          confirm: true,
          acknowledge_low_confidence: lowConfidence ? extra : false,
          expected_version: policy.version
        }, { quiet: true });
        this.showToast(res.changed ? `Threshold applied: policy v${res.policy.version}.` : 'Threshold already active; no change.', 'success');
        await this.loadPolicy();
      }
    });
  }

  // --- View 5: Subgroup Bias Auditing (FR-4) ---
  renderSubgroupsView() {
    this.loadSubgroupGroups();
    this.loadSubgroupHistory();
    if (this.subgroupResult) this.showSubgroupResult(this.subgroupResult);
  }

  async loadSubgroupGroups() {
    const tbody = document.getElementById('sg-groups-body');
    if (!tbody) return;
    try {
      const groups = await api.getSubgroupGroups({ quiet: true });
      tbody.innerHTML = groups.length === 0
        ? `<tr><td colspan="2" style="text-align:center; color:#64748B;">No consented subjects with embeddings yet.</td></tr>`
        : groups.map(g => `
          <tr>
            <td>${escapeHtml(g.group)}</td>
            <td>${g.suppressed ? '<span class="badge badge-neutral">suppressed (&lt;3 subjects)</span>' : fmtNum(g.subjects)}</td>
          </tr>`).join('');
    } catch (e) {
      tbody.innerHTML = `<tr><td colspan="2" style="color:#FCA5A5;">${escapeHtml(describeApiError(e))}</td></tr>`;
    }
  }

  async runSubgroupAudit() {
    const form = document.getElementById('sg-audit-form');
    if (!form.reportValidity()) return;
    const errorBox = document.getElementById('sg-error-box');
    const button = document.getElementById('sg-run-btn');
    const body = { model_name: document.getElementById('sg-model-name').value.trim() };
    const version = document.getElementById('sg-model-version').value.trim();
    if (version) body.model_version = version;
    const thr = document.getElementById('sg-threshold').value;
    if (thr !== '') body.operating_threshold = Number(thr);

    errorBox.hidden = true;
    button.disabled = true;
    button.textContent = 'Running…';
    try {
      this.showSubgroupResult(await api.runSubgroupAudit(body, { quiet: true }));
      this.loadSubgroupHistory();
    } catch (e) {
      errorBox.textContent = `Audit failed - ${describeApiError(e)}`;
      errorBox.hidden = false;
    } finally {
      button.disabled = false;
      button.textContent = 'Run audit';
    }
  }

  showSubgroupResult(r) {
    this.subgroupResult = r;
    document.getElementById('sg-error-box').hidden = true;
    document.getElementById('sg-result').hidden = false;
    document.getElementById('sg-result-id').textContent = shortHash(r.run_id, 12);

    document.getElementById('sg-summary').innerHTML = `
      ${r.summary ? `<div style="margin-bottom:6px; color:#CBD5E1;">${escapeHtml(r.summary)}</div>` : ''}
      <strong>Threshold:</strong> ${fmtNum(r.operating_threshold)} (${escapeHtml(r.threshold_source ?? 'n/a')}) ·
      <strong>Target FAR:</strong> ${fmtPct(r.target_far)} ·
      <strong>min_group_n:</strong> ${fmtNum(r.min_group_n)} ·
      <strong>Compared groups:</strong> ${(r.eligible_groups || []).length} ·
      <strong>Suppressed groups:</strong> ${fmtNum(r.suppressed_groups)}`;

    // The server names confirmed disparities BIAS-*-DISPARITY (95% intervals do not overlap)
    // and unconfirmed gaps BIAS-*-GAP-UNCONFIRMED (intervals overlap). Grouped as named.
    const rules = r.rules || [];
    const confirmed = rules.filter(x => /^BIAS-.*-DISPARITY$/.test(x.rule));
    const unconfirmed = rules.filter(x => /^BIAS-.*-GAP-UNCONFIRMED$/.test(x.rule));
    const list = (items) => `<ul class="rule-list">${items.map(x => `<li><strong>${escapeHtml(x.rule)}</strong> — ${escapeHtml(x.reason)}</li>`).join('')}</ul>`;

    const cBox = document.getElementById('sg-confirmed-box');
    cBox.className = `explain-box ${confirmed.length ? 'danger' : 'success'}`;
    cBox.innerHTML = `<div style="font-weight:700; font-size:13px;">Confirmed disparity (${confirmed.length})</div>
      ${confirmed.length ? list(confirmed) : '<div style="font-size:12px; color:#94A3B8; margin-top:4px;">None confirmed by the server.</div>'}`;

    const uBox = document.getElementById('sg-unconfirmed-box');
    uBox.className = 'explain-box';
    uBox.innerHTML = `<div style="font-weight:700; font-size:13px;">Unconfirmed gaps (${unconfirmed.length})</div>
      ${unconfirmed.length ? list(unconfirmed) : '<div style="font-size:12px; color:#94A3B8; margin-top:4px;">None.</div>'}
      <div style="font-size:11px; color:#64748B; margin-top:6px;">A gap above tolerance whose 95% intervals overlap - more samples are needed before calling it bias.</div>`;

    const cmpRow = (label, c) => {
      if (!c || c.worst_group == null) return `<tr><td>${label}</td><td colspan="6" style="color:#64748B;">Fewer than two comparable groups.</td></tr>`;
      return `
        <tr>
          <td><strong>${label}</strong></td>
          <td>${escapeHtml(c.best_group)} · ${fmtPct(c.best)}</td>
          <td>${escapeHtml(c.worst_group)} · ${fmtPct(c.worst)}</td>
          <td>${fmtPct(c.gap)}</td>
          <td>${fmtPct(c.tolerance)}</td>
          <td>${c.ratio == null ? 'n/a' : `${escapeHtml(c.ratio)}x`}</td>
          <td>${c.significant ? '<span class="badge badge-danger">no - significant</span>' : '<span class="badge badge-neutral">yes - not significant</span>'}</td>
        </tr>`;
    };
    document.getElementById('sg-comparisons-body').innerHTML =
      cmpRow('FRR', r.frr_comparison) + cmpRow('FAR (same-group)', r.far_comparison);

    document.getElementById('sg-decision').innerHTML = this.renderDecisionPanel(r);

    const groups = r.subgroups || [];
    document.getElementById('sg-groups-metrics-body').innerHTML = groups.length === 0
      ? `<tr><td colspan="9" style="text-align:center; color:#64748B;">No groups in this run.</td></tr>`
      : groups.map(g => {
        if (g.status === 'suppressed') {
          // Never show counts or rates for suppressed groups.
          return `
            <tr>
              <td>${escapeHtml(g.group)}</td>
              <td colspan="8"><span class="badge badge-neutral">suppressed (&lt;3 subjects)</span></td>
            </tr>`;
        }
        return `
          <tr>
            <td>${escapeHtml(g.group)}</td>
            <td>${statusBadge(g.status === 'ok' ? 'completed' : g.status)}${g.eligible ? '' : ' <span style="font-size:10px; color:#64748B;">not compared</span>'}</td>
            <td>${fmtNum(g.subjects)}</td>
            <td style="font-family:var(--font-mono); font-size:11px;">${fmtNum(g.genuine_pairs)} / ${fmtNum(g.impostor_pairs)}</td>
            <td>${fmtPct(g.frr)} <span style="font-size:11px; color:#64748B;">${fmtCi(g.frr_ci95)}</span></td>
            <td>${fmtPct(g.far)} <span style="font-size:11px; color:#64748B;">${fmtCi(g.far_ci95)}</span></td>
            <td>${fmtPct(g.far_cross)}</td>
            <td style="font-family:var(--font-mono);">${fmtNum(g.group_threshold_for_target)}</td>
            <td style="font-size:11px; color:#94A3B8;">${escapeHtml(g.warning ?? '')}</td>
          </tr>`;
      }).join('');

    const flagged = new Set();
    if ((r.rules_fired || []).includes('BIAS-FRR-DISPARITY') && r.frr_comparison?.worst_group) {
      flagged.add(r.frr_comparison.worst_group);
    }
    requestAnimationFrame(() => {
      renderDisparityChart(
        document.getElementById('subgroup-chart-canvas'),
        groups.filter(g => g.status !== 'suppressed'),
        flagged
      );
    });
  }

  async loadSubgroupHistory() {
    const tbody = document.getElementById('sg-history-body');
    if (!tbody) return;
    const params = {
      status: document.getElementById('sg-filter-status').value,
      model_name: document.getElementById('sg-filter-model').value.trim(),
      limit: 50
    };
    try {
      const data = await api.listSubgroupRuns(params, { quiet: true });
      tbody.innerHTML = data.items.length === 0
        ? `<tr><td colspan="10" style="text-align:center; color:#64748B;">No runs match these filters.</td></tr>`
        : data.items.map(r => `
          <tr>
            <td style="font-size:11px;">${escapeHtml(fmtTime(r.created_at))}</td>
            <td style="font-family:var(--font-mono); font-size:11px;">${escapeHtml(r.model_name)} ${escapeHtml(r.model_version)}</td>
            <td>${statusBadge(r.status)} ${severityBadge(r.severity)}</td>
            <td>${r.policy_version == null ? 'n/a' : `v${escapeHtml(r.policy_version)}`}</td>
            <td style="font-family:var(--font-mono);">${fmtNum(r.operating_threshold)}</td>
            <td>${fmtPct(r.max_frr_gap)}</td>
            <td>${fmtPct(r.max_far_gap)}</td>
            <td>${fmtNum(r.subgroups_count)}</td>
            <td>${rulesBadges(r.rules_fired)}</td>
            <td><button type="button" class="btn btn-secondary btn-sm" data-run="${escapeHtml(r.run_id)}"
                  onclick="window.app.openRun('subgroups', this.dataset.run)">Open</button></td>
          </tr>`).join('');
    } catch (e) {
      tbody.innerHTML = `<tr><td colspan="10" style="color:#FCA5A5;">${escapeHtml(describeApiError(e))}</td></tr>`;
    }
  }

  async exportRun(kind, format) {
    const r = kind === 'threshold' ? this.thresholdResult : this.subgroupResult;
    if (!r) return;
    try {
      const filename = await api.downloadRunExport(kind, r.run_id, format);
      this.showToast(`Downloaded ${filename}.`, 'success');
    } catch {
      // error toast already shown by the API client
    }
  }

  // --- View 6: Presentation Attack Detection (FR-5) ---
  renderLivenessView() {
    const canCheck = api.can('liveness.check');
    const hint = document.getElementById('liveness-readonly-hint');
    if (hint) hint.hidden = canCheck;
  }

  async runLivenessCheck() {
    const input = document.getElementById('liveness-file-input');
    const button = document.getElementById('liveness-run-btn');
    const errorBox = document.getElementById('liveness-error-box');
    const resultEl = document.getElementById('liveness-result');
    const file = input?.files?.[0];

    errorBox.hidden = true;
    if (!file) {
      errorBox.textContent = 'Choose an image file first.';
      errorBox.hidden = false;
      return;
    }

    button.disabled = true;
    try {
      const result = await api.checkLiveness(file, { quiet: true });
      this.renderLivenessResult(result);
      resultEl.hidden = false;
    } catch (e) {
      resultEl.hidden = true;
      errorBox.textContent = `Liveness check rejected - ${describeApiError(e)}`;
      errorBox.hidden = false;
    } finally {
      button.disabled = false;
    }
  }

  renderLivenessResult(r) {
    const tone = r.status === 'completed' ? 'success' : 'danger';
    const color = tone === 'success' ? 'var(--accent-emerald)' : 'var(--accent-crimson)';

    document.getElementById('liveness-model-tag').textContent = `${r.model} v${r.model_version}`;

    const decisionBox = document.getElementById('liveness-decision-box');
    decisionBox.className = `explain-box ${tone}`;
    decisionBox.innerHTML = `
      <div style="font-weight:700; font-size:14px; color:${color};">${escapeHtml(r.outcome)}</div>
      <div style="display:flex; flex-wrap:wrap; gap:6px; margin-top:8px;">
        <span class="badge ${tone === 'success' ? 'badge-success' : 'badge-danger'}">status: ${escapeHtml(r.status)}</span>
        <span class="badge badge-neutral">result: ${escapeHtml(r.result)}</span>
        <span class="badge badge-neutral">severity: ${escapeHtml(r.severity)}</span>
        <span class="badge badge-neutral">confidence: ${r.confidence == null ? 'n/a' : escapeHtml(r.confidence)}</span>
        <span class="badge badge-neutral">score ${escapeHtml(r.score)} / threshold ${escapeHtml(r.threshold)}</span>
      </div>
      <div style="margin-top:8px; color:#CBD5E1; font-size:12px;"><strong>Recommended action:</strong> ${escapeHtml(r.recommended_action)}</div>
    `;

    // rules_fired[i] is explained by reasons[i]; with no rule fired, reasons holds the pass summary.
    const rulesBox = document.getElementById('liveness-rules-box');
    const rules = r.rules_fired || [];
    const reasons = r.reasons || [];
    if (rules.length === 0) {
      rulesBox.innerHTML = `
        <div style="font-size:12px; color:#94A3B8;">No rule fired.</div>
        ${reasons.map(text => `<div style="font-size:12px; color:#CBD5E1; margin-top:4px;">${escapeHtml(text)}</div>`).join('')}`;
    } else {
      rulesBox.innerHTML = `
        <div class="table-container"><table class="data-table"><tbody>
          ${rules.map((rule, i) => `
            <tr>
              <td style="white-space:nowrap;"><span class="badge badge-danger">${escapeHtml(rule)}</span></td>
              <td style="font-size:12px; color:#CBD5E1;">${escapeHtml(reasons[i] ?? '')}</td>
            </tr>`).join('')}
        </tbody></table></div>`;
    }

    const metrics = r.metrics || {};
    document.getElementById('liveness-cues-body').innerHTML = Object.keys(metrics).map(key => `
      <tr>
        <td style="font-size:12px;">${escapeHtml(LIVENESS_CUE_LABELS[key] || key)}</td>
        <td style="font-family:var(--font-mono); font-size:12px; text-align:right;">${escapeHtml(metrics[key])}</td>
      </tr>`).join('');

    const evidence = [
      ['decision_id', r.decision_id],
      ['config_hash', r.config_hash],
      ['model', `${r.model} v${r.model_version}`],
      ['engine_version', r.engine_version],
      ['input_ref', r.input_ref],
      ['clean_ref', r.clean_ref],
      ['image', `${String(r.detected_type).toUpperCase()} ${r.width}×${r.height}`],
      ['latency_ms', r.latency_ms],
      ['created_at', r.created_at]
    ];
    document.getElementById('liveness-evidence-body').innerHTML = evidence.map(([k, v]) => `
      <tr>
        <td style="font-family:var(--font-mono); font-size:11px; color:#94A3B8; white-space:nowrap;">${k}</td>
        <td style="font-family:var(--font-mono); font-size:11px; word-break:break-all;">${escapeHtml(v)}</td>
      </tr>`).join('');
  }

  // --- View 7: Privacy-Preserving Deletion (FR-6) ---
  renderDeletionView() {
    this.populateSubjectSelect(document.getElementById('deletion-subject-select'), { includeWithdrawn: true });
    if (this.lastReceipt) this.showDeletionReceipt(this.lastReceipt);
    this.loadDeletionHistory(0);
  }

  openDeleteDialog() {
    const id = document.getElementById('deletion-subject-select')?.value;
    const subject = api.localSubjects.find(s => s.id === id);
    if (!subject) {
      this.showToast('Choose a subject first.', 'error');
      return;
    }
    this.deleteTarget = subject;
    document.getElementById('delete-subject-label').textContent = `${subject.subject_code} (${subject.group}, ${subject.image_count} images, consent ${subject.consent_status})`;
    document.getElementById('delete-expected-code').textContent = subject.subject_code;
    document.getElementById('delete-typed-code').value = '';
    document.getElementById('delete-reason').value = '';
    document.getElementById('delete-error').hidden = true;
    document.getElementById('delete-submit').disabled = true;
    document.getElementById('modal-delete').classList.add('active');
    document.getElementById('delete-typed-code').focus();
  }

  async submitDeleteDialog() {
    const target = this.deleteTarget;
    const errBox = document.getElementById('delete-error');
    const typed = document.getElementById('delete-typed-code').value;
    if (!target || typed !== target.subject_code) {
      errBox.textContent = 'The typed code does not match.';
      errBox.hidden = false;
      return;
    }
    const reason = document.getElementById('delete-reason').value.trim().slice(0, 200);
    const submit = document.getElementById('delete-submit');
    submit.disabled = true;
    try {
      const receipt = await api.deleteSubject(target.id, reason || null, { quiet: true });
      document.getElementById('modal-delete').classList.remove('active');
      this.deleteTarget = null;
      this.showToast('Subject permanently deleted. Receipt issued.', 'success');
      this.showDeletionReceipt(receipt);
      await api.refreshSubjects().catch(() => {});
      this.populateSubjectSelect(document.getElementById('deletion-subject-select'), { includeWithdrawn: true });
      this.loadDeletionHistory(0);
    } catch (e) {
      errBox.textContent = describeApiError(e);
      errBox.hidden = false;
      submit.disabled = false;
    }
  }

  showDeletionReceipt(r) {
    this.lastReceipt = r;
    document.getElementById('deletion-receipt-card').hidden = false;
    document.getElementById('deletion-receipt-body').innerHTML = `
      <div class="explain-box success">
        <div style="font-weight:700; font-size:13px;">${escapeHtml(r.status)}</div>
        <div style="font-size:12px; color:#CBD5E1; margin-top:4px;">${escapeHtml(r.statement)}</div>
        <dl class="decision-grid">
          <dt>tombstone_hash</dt><dd>${escapeHtml(r.tombstone_hash)}</dd>
          <dt>subject_hash</dt><dd>${escapeHtml(r.subject_hash)}</dd>
          <dt>images_shredded</dt><dd>${fmtNum(r.images_shredded)}</dd>
          <dt>embeddings_destroyed</dt><dd>${fmtNum(r.embeddings_destroyed)}</dd>
          <dt>deleted_at</dt><dd>${escapeHtml(fmtTime(r.deleted_at))}</dd>
          ${r.decision?.decision_id ? `<dt>decision_id</dt><dd>${escapeHtml(r.decision.decision_id)}</dd>` : ''}
          ${r.decision?.config_hash ? `<dt>config_hash</dt><dd>${escapeHtml(r.decision.config_hash)}</dd>` : ''}
        </dl>
        ${r.rules_fired?.length ? `<div style="font-size:12px;"><strong>Rules fired:</strong> ${rulesBadges(r.rules_fired)}</div>` : ''}
        ${r.reasons?.length ? `<ul class="reason-list">${r.reasons.map(x => `<li>${escapeHtml(x)}</li>`).join('')}</ul>` : ''}
        <div style="margin-top:10px;">
          <button type="button" class="btn btn-secondary btn-sm" data-hash="${escapeHtml(r.tombstone_hash)}"
            onclick="window.app.verifyDeletionReceipt(this.dataset.hash)">Verify this receipt</button>
        </div>
      </div>`;
  }

  async verifyDeletionReceipt(hash) {
    const input = document.getElementById('deletion-verify-hash');
    if (hash) input.value = hash;
    else if (!document.getElementById('deletion-verify-form').reportValidity()) return;
    const tombstone = input.value.trim();
    const box = document.getElementById('deletion-verify-result');
    box.hidden = false;
    box.className = 'explain-box';
    box.textContent = 'Verifying…';
    try {
      const v = await api.verifyDeletion(tombstone, { quiet: true });
      box.className = `explain-box ${v.verified ? 'success' : 'danger'}`;
      box.innerHTML = `
        <div style="font-weight:700; font-size:13px;">${v.verified ? '✓ Verified' : '✗ Not verified'}</div>
        <div style="font-size:12px; color:#CBD5E1; margin-top:4px;">${escapeHtml(v.statement)}</div>
        <dl class="decision-grid">
          <dt>tombstone_hash</dt><dd>${escapeHtml(v.tombstone_hash)}</dd>
          <dt>subject_hash</dt><dd>${escapeHtml(v.subject_hash ?? 'n/a')}</dd>
          <dt>audit_seq</dt><dd>${fmtNum(v.audit_seq)}</dd>
        </dl>
        <button type="button" class="btn btn-secondary btn-sm" data-hash="${escapeHtml(v.tombstone_hash)}"
          onclick="window.app.loadDeletionReceipt(this.dataset.hash)">Show receipt</button>`;
    } catch (e) {
      box.className = 'explain-box danger';
      box.textContent = `Verification failed - ${describeApiError(e)}`;
    }
  }

  async loadDeletionReceipt(hash) {
    try {
      this.showDeletionReceipt(await api.getDeletionReceipt(hash, { quiet: true }));
      document.getElementById('deletion-receipt-card').scrollIntoView({ behavior: 'smooth', block: 'start' });
    } catch (e) {
      this.showToast(describeApiError(e), 'error');
    }
  }

  async loadDeletionHistory(direction) {
    const tbody = document.getElementById('deletion-history-body');
    if (!tbody) return;
    const limit = 20;
    if (direction === 0) this.deletionOffset = 0;
    else this.deletionOffset = Math.max(0, this.deletionOffset + direction * limit);
    try {
      const data = await api.listDeletionHistory({ limit, offset: this.deletionOffset }, { quiet: true });
      tbody.innerHTML = data.items.length === 0
        ? `<tr><td colspan="8" style="text-align:center; color:#64748B;">No deletions recorded.</td></tr>`
        : data.items.map(d => `
          <tr>
            <td style="font-size:11px;">${escapeHtml(fmtTime(d.deleted_at))}</td>
            <td style="font-family:var(--font-mono); font-size:10px;" title="${escapeHtml(d.subject_hash)}">${escapeHtml(shortHash(d.subject_hash))}</td>
            <td>${fmtNum(d.images_shredded)}</td>
            <td>${fmtNum(d.embeddings_destroyed)}</td>
            <td><span class="badge badge-success">${escapeHtml(d.status)}</span></td>
            <td>${escapeHtml(d.actor_role ?? 'n/a')}</td>
            <td style="font-family:var(--font-mono); font-size:10px; color:var(--accent-cyan);" title="${escapeHtml(d.tombstone_hash)}">${escapeHtml(shortHash(d.tombstone_hash))}</td>
            <td><button type="button" class="btn btn-secondary btn-sm" data-hash="${escapeHtml(d.tombstone_hash)}"
                  onclick="window.app.verifyDeletionReceipt(this.dataset.hash)">Verify</button></td>
          </tr>`).join('');
      const from = data.total === 0 ? 0 : this.deletionOffset + 1;
      document.getElementById('deletion-page-info').textContent =
        `${from}–${this.deletionOffset + data.items.length} of ${data.total}`;
      document.getElementById('deletion-prev').disabled = this.deletionOffset === 0;
      document.getElementById('deletion-next').disabled = this.deletionOffset + limit >= data.total;
    } catch (e) {
      tbody.innerHTML = `<tr><td colspan="8" style="color:#FCA5A5;">${escapeHtml(describeApiError(e))}</td></tr>`;
    }
  }

  // --- View 8: Evaluation Suite (T1-T6, T-final) - every case calls the backend ---
  async runAllEvaluations() {
    if (!api.can('evaluation.run')) {
      this.showToast('Not permitted.', 'error');
      return;
    }
    this.switchView('evaluation');
    await this.evalSuite.runAll();
  }

  renderEvaluationView() {
    this.evalSuite.mount(document.getElementById('evaluation-suite-root'));
  }

  // --- View 9: Audit Trail & Hash Chain (server) ---
  renderAuditView() {
    this.verifyServerChain();
    this.loadAuditEvents('latest');
  }

  async verifyServerChain() {
    const box = document.getElementById('audit-verify-box');
    if (box) { box.className = 'explain-box'; box.textContent = 'Verifying the server chain…'; }
    let st;
    try {
      st = await api.verifyAudit({ quiet: true });
      this.auditStatus = st;
    } catch (e) {
      if (box) { box.className = 'explain-box danger'; box.textContent = `Verification failed - ${describeApiError(e)}`; }
      return;
    } finally {
      this.updateTelemetryAndState();
    }
    if (!box) return;
    box.className = `explain-box ${st.chain_ok ? 'success' : 'danger'}`;
    box.innerHTML = `
      <div style="font-weight:700; font-size:13px;">chain_ok: ${st.chain_ok ? 'true - chain intact' : 'false - chain BROKEN'}</div>
      <dl class="decision-grid">
        <dt>entries</dt><dd>${fmtNum(st.entries)}</dd>
        ${st.chain_ok ? '' : `<dt>broken_at</dt><dd>${fmtNum(st.broken_at)}</dd><dt>reason</dt><dd>${escapeHtml(st.reason ?? '')}</dd>`}
        <dt>head_hash</dt><dd>${escapeHtml(st.head_hash)}</dd>
        <dt>checked</dt><dd>${escapeHtml(new Date().toLocaleString())}</dd>
      </dl>`;
  }

  /**
   * GET /audit/events pages by cursor (after_seq). 'latest' uses the entry count from
   * /audit/verify to jump to the newest page.
   */
  async loadAuditEvents(direction) {
    const tbody = document.getElementById('audit-table-body');
    if (!tbody) return;
    const limit = Number(document.getElementById('audit-page-size').value) || 50;
    let after;
    if (direction === 'first') {
      this.auditCursors = [0];
      after = 0;
    } else if (direction === 'next') {
      const last = this.auditPage[this.auditPage.length - 1];
      if (!last) return;
      after = last.seq;
      this.auditCursors.push(after);
    } else if (direction === 'prev') {
      if (this.auditCursors.length > 1) this.auditCursors.pop();
      after = this.auditCursors[this.auditCursors.length - 1];
    } else { // latest
      const st = this.auditStatus || await this.refreshAuditStatus();
      after = Math.max(0, (st?.entries ?? 0) - limit);
      this.auditCursors = after > 0 ? [0, after] : [0];
    }

    tbody.innerHTML = `<tr><td colspan="7" style="text-align:center; color:#64748B;">Loading…</td></tr>`;
    try {
      this.auditPage = await api.getAuditEvents({ limit, after_seq: after }, { quiet: true });
    } catch (e) {
      this.auditPage = [];
      tbody.innerHTML = `<tr><td colspan="7" style="color:#FCA5A5;">${escapeHtml(describeApiError(e))}</td></tr>`;
      return;
    }
    const first = this.auditPage[0]?.seq;
    const last = this.auditPage[this.auditPage.length - 1]?.seq;
    document.getElementById('audit-page-info').textContent = this.auditPage.length
      ? `seq ${first}–${last}${this.auditStatus ? ` of ${this.auditStatus.entries}` : ''}`
      : 'no entries';
    document.getElementById('audit-prev').disabled = this.auditCursors.length <= 1;
    document.getElementById('audit-next').disabled = this.auditPage.length < limit;
    this.renderAuditPage();
  }

  renderAuditPage() {
    const tbody = document.getElementById('audit-table-body');
    if (!tbody) return;
    const needle = document.getElementById('audit-filter-event').value.trim().toLowerCase();
    const rows = needle ? this.auditPage.filter(e => String(e.event).toLowerCase().includes(needle)) : this.auditPage;
    if (rows.length === 0) {
      tbody.innerHTML = `<tr><td colspan="7" style="text-align:center; color:#64748B;">${needle ? 'No events on this page match the filter.' : 'No events.'}</td></tr>`;
      return;
    }
    tbody.innerHTML = rows.map(e => `
      <tr>
        <td><span class="badge badge-info">#${escapeHtml(e.seq)}</span></td>
        <td><strong style="color:#F1F5F9;">${escapeHtml(e.event)}</strong></td>
        <td><span class="badge badge-neutral">${escapeHtml(e.actor_role ?? 'system')}</span></td>
        <td style="font-size:11px; white-space:nowrap;">${escapeHtml(fmtTime(e.created_at))}</td>
        <td class="payload-cell">${escapeHtml(JSON.stringify(e.payload))}</td>
        <td style="font-family:var(--font-mono); font-size:10px; color:#64748B;" title="${escapeHtml(e.prev_hash)}">${escapeHtml(shortHash(e.prev_hash, 14))}</td>
        <td style="font-family:var(--font-mono); font-size:10px; color:var(--accent-cyan);" title="${escapeHtml(e.entry_hash)}">${escapeHtml(shortHash(e.entry_hash, 14))}</td>
      </tr>`).join('');
  }

  // --- View 10: Reports (server) ---
  renderReportsView() {
    // Preview is loaded on demand.
  }

  reportParams() {
    const params = {};
    const runId = document.getElementById('report-run-id').value.trim();
    if (runId) params.run_id = runId;
    const tail = document.getElementById('report-audit-tail').value;
    if (tail !== '') params.audit_tail = Math.min(200, Math.max(1, Number(tail) || 20));
    return params;
  }

  async previewJsonReport() {
    const pre = document.getElementById('report-json-preview');
    pre.textContent = 'Loading…';
    try {
      const report = await api.getJsonReport(this.reportParams(), { quiet: true });
      pre.textContent = JSON.stringify(report, null, 2);
    } catch (e) {
      pre.textContent = `Could not load the report - ${describeApiError(e)}`;
    }
  }

  async downloadReport(format) {
    try {
      const qs = format === 'json' ? new URLSearchParams(this.reportParams()).toString() : '';
      const filename = await api.downloadFile(`/reports/${format}${qs ? `?${qs}` : ''}`, `facetrust_report.${format}`);
      this.showToast(`Downloaded ${filename}.`, 'success');
    } catch {
      // error toast already shown by the API client
    }
  }

  /** Evidence package: backend responses + this session's evaluation results (reports.js). */
  async downloadEvidencePackage() {
    const btn = document.getElementById('report-package-btn');
    const list = document.getElementById('report-package-summary');
    btn.disabled = true;
    list.innerHTML = '<li>Collecting server data…</li>';
    try {
      const params = this.reportParams();
      const pkg = await buildEvidencePackage({
        auditTail: params.audit_tail,
        runId: params.run_id,
        evaluationResults: this.evalSuite.exportRecords()
      });
      list.innerHTML = summarizePackage(pkg).map(p =>
        `<li><span class="badge ${p.ok ? 'badge-success' : 'badge-danger'}">${p.ok ? 'ok' : 'error'}</span>
          <strong>${escapeHtml(p.label)}:</strong> ${escapeHtml(p.text)}</li>`).join('');
      downloadJson(pkg, `facetrust-evidence-package-${Date.now()}.json`);
    } catch (e) {
      list.innerHTML = `<li style="color:#FCA5A5;">${escapeHtml(describeApiError(e))}</li>`;
    } finally {
      btn.disabled = false;
    }
  }

  async downloadLatestRun(kind, format) {
    try {
      const filename = await downloadLatestRunExport(kind, format);
      if (filename) this.showToast(`Downloaded ${filename}.`, 'success');
      else this.showToast(`No ${kind === 'threshold' ? 'threshold' : 'subgroup'} run exists yet.`, 'error');
    } catch {
      // error toast already shown by the API client
    }
  }

  // --- View 11: Policy (GET/PATCH /policy admin; history admin + auditor) ---
  renderPolicyView() {
    if (api.can('policy.write')) this.loadSystemPolicy();
    this.loadPolicyHistory();
  }

  async loadSystemPolicy() {
    const container = document.getElementById('policy-tunables-container');
    const meta = document.getElementById('policy-meta');
    try {
      this.systemPolicy = await api.getSystemPolicy({ quiet: true });
    } catch (e) {
      this.systemPolicy = null;
      meta.innerHTML = `<span style="color:#FCA5A5;">${escapeHtml(describeApiError(e))}</span>`;
      container.innerHTML = '';
      return null;
    }
    const p = this.systemPolicy;
    document.getElementById('policy-version-tag').textContent = `v${p.config_version}`;
    meta.innerHTML = `<strong>config_hash:</strong> <code>${escapeHtml(p.config_hash)}</code> ·
      <strong>applied:</strong> ${escapeHtml(fmtTime(p.applied_at))}`;

    const valueOf = (key) => key.split('.').reduce((node, part) => (node == null ? undefined : node[part]), p.config);
    container.innerHTML = p.tunables.map(key => {
      const hint = APP_CONFIG.tunableRanges[key] || {};
      const id = `policy-input-${key.replace(/\./g, '-')}`;
      const current = valueOf(key);
      return `
        <div style="background:#171E2C; border:1px solid #243046; border-radius:8px; padding:12px; margin-bottom:10px;">
          <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; flex-wrap:wrap;">
            <label class="form-label" for="${id}" style="margin:0;">${escapeHtml(hint.label || key)}</label>
            <span class="badge badge-info" style="font-family:var(--font-mono);">${escapeHtml(key)}</span>
          </div>
          ${hint.desc ? `<div style="font-size:11px; color:#64748B; margin:4px 0 8px;">${escapeHtml(hint.desc)}</div>` : ''}
          <div style="display:flex; align-items:center; gap:12px; flex-wrap:wrap;">
            <input type="number" class="form-input" id="${id}" data-key="${escapeHtml(key)}" data-type="${hint.type || 'float'}"
              data-current="${escapeHtml(current)}" value="${escapeHtml(current)}"
              ${hint.min != null ? `min="${hint.min}"` : ''} ${hint.max != null ? `max="${hint.max}"` : ''}
              step="${hint.step ?? 'any'}" style="max-width:160px; font-family:var(--font-mono);">
            <span style="font-size:11px; color:#64748B;">current: ${escapeHtml(current)}${hint.min != null ? ` · allowed ${hint.min} to ${hint.max}` : ''}</span>
          </div>
        </div>`;
    }).join('');
    return p;
  }

  reviewPolicyChanges() {
    const p = this.systemPolicy;
    if (!p) return;
    const changes = {};
    const rows = [];
    document.querySelectorAll('#policy-tunables-container input[data-key]').forEach(input => {
      if (input.value === '') return;
      const value = input.dataset.type === 'int' ? parseInt(input.value, 10) : Number(input.value);
      const current = Number(input.dataset.current);
      if (!Number.isNaN(value) && value !== current) {
        changes[input.dataset.key] = value;
        rows.push(`<li><code>${escapeHtml(input.dataset.key)}</code>: ${escapeHtml(input.dataset.current)} → <strong>${escapeHtml(value)}</strong></li>`);
      }
    });
    if (rows.length === 0) {
      this.showToast('No tunable was changed.', 'error');
      return;
    }
    const loadedVersion = p.config_version;
    this.openConfirmDialog({
      title: `Change system policy (v${loadedVersion})`,
      bodyHtml: `<ul class="reason-list" style="color:#CBD5E1;">${rows.join('')}</ul>
        <div style="margin-top:8px;">A new policy version is created and the change is written to the audit log.</div>`,
      confirmLabel: 'Apply policy change',
      onConfirm: async ({ reason }) => {
        // PATCH /policy has no expected_version field, so re-read the version right before
        // sending and stop if someone else changed it (best effort; the server does not lock).
        const fresh = await api.getSystemPolicy({ quiet: true });
        if (fresh.config_version !== loadedVersion) {
          await this.loadSystemPolicy();
          throw new Error(`The policy changed to v${fresh.config_version} since you loaded v${loadedVersion}. Review the new values and try again.`);
        }
        const res = await api.updateSystemPolicy(changes, reason, { quiet: true });
        this.showToast(`Policy updated to v${res.config_version}.`, 'success');
        await this.loadSystemPolicy();
        this.loadPolicyHistory();
        this.loadPolicy(); // header pill / threshold policy card
      }
    });
  }

  async loadPolicyHistory() {
    const tbody = document.getElementById('policy-history-body');
    if (!tbody) return;
    try {
      // /policy/history has no reason field; /threshold/policy/history reads the same
      // policy_versions rows and does, so reasons are matched by version number.
      const [hist, withReasons] = await Promise.all([
        api.getSystemPolicyHistory({ limit: 50 }, { quiet: true }),
        api.getThresholdPolicyHistory({ limit: 50 }, { quiet: true }).catch(() => null)
      ]);
      const reasons = new Map((withReasons?.items || []).map(v => [v.version, v.reason]));
      tbody.innerHTML = hist.items.length === 0
        ? `<tr><td colspan="6" style="text-align:center; color:#64748B;">No versions.</td></tr>`
        : hist.items.map(v => `
          <tr>
            <td>v${escapeHtml(v.config_version)} ${v.is_active ? '<span class="badge badge-success">active</span>' : ''}</td>
            <td style="font-size:11px;">${escapeHtml(fmtTime(v.applied_at))}</td>
            <td style="font-family:var(--font-mono); font-size:10px;" title="${escapeHtml(v.applied_by ?? '')}">${escapeHtml(shortHash(v.applied_by ?? 'system', 10))}</td>
            <td>${v.changes.length
              ? `<ul class="reason-list" style="color:#CBD5E1;">${v.changes.map(c => `<li><code>${escapeHtml(c.key)}</code>: ${escapeHtml(c.old)} → <strong>${escapeHtml(c.new)}</strong></li>`).join('')}</ul>`
              : '<span style="font-size:11px; color:#64748B;">initial version</span>'}</td>
            <td style="font-size:12px;">${reasons.has(v.config_version) ? escapeHtml(reasons.get(v.config_version) ?? '') : '<span style="color:#64748B;">n/a</span>'}</td>
            <td style="font-family:var(--font-mono); font-size:10px;" title="${escapeHtml(v.config_hash)}">${escapeHtml(shortHash(v.config_hash, 14))}</td>
          </tr>`).join('');
    } catch (e) {
      tbody.innerHTML = `<tr><td colspan="6" style="color:#FCA5A5;">${escapeHtml(describeApiError(e))}</td></tr>`;
    }
  }

  // --- View 12: Users (admin) ---
  renderUsersView() {
    this.loadUsers(0);
  }

  async loadUsers(direction) {
    const tbody = document.getElementById('users-table-body');
    if (!tbody) return;
    const limit = 25;
    if (direction === 0) this.usersOffset = 0;
    else this.usersOffset = Math.max(0, this.usersOffset + direction * limit);
    try {
      const data = await api.listUsers({ limit, offset: this.usersOffset }, { quiet: true });
      const me = api.currentUser?.id;
      tbody.innerHTML = data.items.map(u => {
        const self = u.id === me;
        const options = Object.values(APP_CONFIG.roles)
          .map(r => `<option value="${r}" ${r === u.role ? 'selected' : ''}>${r}</option>`).join('');
        return `
          <tr>
            <td>${escapeHtml(u.email)}${self ? ' <span class="badge badge-info">you</span>' : ''}</td>
            <td>
              <label class="visually-hidden" for="role-${escapeHtml(u.id)}">Role for ${escapeHtml(u.email)}</label>
              <select class="form-select" id="role-${escapeHtml(u.id)}" style="min-width:110px;" ${u.is_active ? '' : 'disabled'}>${options}</select>
            </td>
            <td>${u.is_active ? '<span class="badge badge-success">active</span>' : '<span class="badge badge-neutral">deactivated</span>'}</td>
            <td style="font-size:11px;">${escapeHtml(fmtTime(u.created_at))}</td>
            <td style="font-size:11px;">${u.last_login_at ? escapeHtml(fmtTime(u.last_login_at)) : '<span style="color:#64748B;">never</span>'}</td>
            <td style="white-space:nowrap;">
              <button type="button" class="btn btn-secondary btn-sm" data-user="${escapeHtml(u.id)}" data-email="${escapeHtml(u.email)}"
                onclick="window.app.saveUserRole(this.dataset.user, this.dataset.email)" ${u.is_active ? '' : 'disabled'}>Save role</button>
              <button type="button" class="btn btn-danger btn-sm" data-user="${escapeHtml(u.id)}" data-email="${escapeHtml(u.email)}"
                onclick="window.app.deactivateUser(this.dataset.user, this.dataset.email)"
                ${u.is_active && !self ? '' : 'disabled'} ${self ? 'title="You cannot deactivate your own account"' : ''}>Deactivate</button>
            </td>
          </tr>`;
      }).join('') || `<tr><td colspan="6" style="text-align:center; color:#64748B;">No users.</td></tr>`;
      document.getElementById('users-page-info').textContent =
        `${data.total === 0 ? 0 : this.usersOffset + 1}–${this.usersOffset + data.items.length} of ${data.total}`;
      document.getElementById('users-prev').disabled = this.usersOffset === 0;
      document.getElementById('users-next').disabled = this.usersOffset + limit >= data.total;
    } catch (e) {
      tbody.innerHTML = `<tr><td colspan="6" style="color:#FCA5A5;">${escapeHtml(describeApiError(e))}</td></tr>`;
    }
  }

  async saveUserRole(userId, email) {
    const role = document.getElementById(`role-${userId}`)?.value;
    if (!role) return;
    if (!confirm(`Change the role of ${email} to "${role}"?`)) {
      this.loadUsers(0);
      return;
    }
    try {
      await api.updateUserRole(userId, role, { quiet: true });
      this.showToast(`${email} is now ${role}.`, 'success');
      if (userId === api.currentUser?.id) {
        // Own role changed: refresh the session user and the permission-based UI.
        await api.me();
        this.renderUserHeader();
        this.updateRolePermissionsUI();
        if (!api.can('users.manage')) {
          this.switchView('dashboard');
          return;
        }
      }
    } catch (e) {
      this.showToast(describeApiError(e), 'error');
    }
    this.loadUsers(0);
  }

  async deactivateUser(userId, email) {
    if (!confirm(`Deactivate ${email}? Their sessions are revoked and they can no longer sign in. There is no reactivate endpoint.`)) return;
    try {
      await api.deactivateUser(userId, { quiet: true });
      this.showToast(`${email} deactivated.`, 'success');
    } catch (e) {
      this.showToast(describeApiError(e), 'error');
    }
    this.loadUsers(0);
  }

  // Modal actions
  openRegisterModal() {
    const err = document.getElementById('reg-error');
    if (err) err.hidden = true;
    // Default the consent date to today (local); the server rejects future dates.
    const dateEl = document.getElementById('reg-consent-date');
    if (dateEl && !dateEl.value) {
      const d = new Date();
      dateEl.value = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
    }
    document.getElementById('modal-register-subject')?.classList.add('active');
    document.getElementById('reg-subject-code')?.focus();
  }

  async submitRegisterSubject() {
    const code = document.getElementById('reg-subject-code').value.trim();
    const date = document.getElementById('reg-consent-date').value;
    const purpose = document.getElementById('reg-purpose').value;
    const group = document.getElementById('reg-group').value;
    const errBox = document.getElementById('reg-error');
    errBox.hidden = true;

    if (!code || !date) {
      errBox.textContent = 'Enter a subject identifier and a consent date.';
      errBox.hidden = false;
      return;
    }

    try {
      await api.createSubject({
        subject_code: code,
        consent_given: true,
        consent_date: date,
        purpose,
        group
      }, { quiet: true });
    } catch (e) {
      errBox.textContent = describeApiError(e); // keep the dialog open
      errBox.hidden = false;
      return;
    }

    document.querySelectorAll('.modal-backdrop').forEach(m => m.classList.remove('active'));
    document.getElementById('reg-subject-code').value = '';
    this.showToast(`Subject ${code} registered.`, 'success');
    this.renderDatasetView();
  }

  async triggerWithdrawConsent(subjectId) {
    if (!subjectId) return;
    const subject = api.localSubjects.find(s => s.id === subjectId);
    const reason = prompt(
      `Withdraw consent for ${subject?.subject_code ?? 'this subject'}?\n` +
      'Further image uploads and embedding for this subject will be refused.\n\n' +
      'Reason (optional, max 200 characters, no personal data):',
      ''
    );
    if (reason === null) return; // cancelled
    try {
      await api.withdrawConsent(subjectId, reason.trim().slice(0, 200) || null);
      this.showToast('Consent withdrawn.', 'success');
    } catch {
      return; // error toast already shown
    }
    this.renderDatasetView();
    this.renderDeletionView();
  }

  // FR-1: upload to POST /dataset/subjects/{id}/images; the server does all validation.
  async handleFileSelect(event) {
    const file = event.target.files?.[0];
    if (!file) return;

    const resultBox = document.getElementById('upload-validation-result');
    if (!resultBox) return;
    const subjectId = document.getElementById('upload-subject-select')?.value;
    resultBox.hidden = false;

    if (!subjectId) {
      resultBox.className = 'explain-box danger';
      resultBox.textContent = 'Register a subject first, then choose it above.';
      return;
    }
    const subject = api.localSubjects.find(s => s.id === subjectId);

    resultBox.className = 'explain-box';
    resultBox.textContent = `Uploading ${file.name} (${(file.size / 1024).toFixed(1)} KB)…`;

    try {
      const img = await api.uploadSubjectImage(subjectId, file, { quiet: true });
      resultBox.className = 'explain-box success';
      resultBox.innerHTML = `
        <div style="font-weight:700; font-size:13px; color:var(--accent-emerald); margin-bottom:4px;">
          ✓ Image accepted and stored encrypted for ${escapeHtml(subject?.subject_code ?? subjectId)}
        </div>
        <div style="color:#CBD5E1; font-size:12px; margin-bottom:6px;">
          Format: <strong>${escapeHtml(String(img.detected_type).toUpperCase())}</strong> •
          Dimensions: <strong>${escapeHtml(img.width)}×${escapeHtml(img.height)} px</strong> •
          Embedding: <strong>extracted at upload</strong>
          (<a href="#" onclick="event.preventDefault(); window.app.openEmbeddingsFor('${escapeHtml(subjectId)}')">view in Biometric Vectors</a>)
        </div>
        <div style="font-family:var(--font-mono); font-size:11px; color:#64748B; word-break:break-all;">
          image_id: ${escapeHtml(img.id)}<br>
          input_hash: ${escapeHtml(img.input_hash)}<br>
          clean_hash: ${escapeHtml(img.clean_hash)}
        </div>`;
    } catch (e) {
      resultBox.className = 'explain-box danger';
      resultBox.innerHTML = `
        <div style="font-weight:700; font-size:13px; color:var(--accent-crimson); margin-bottom:4px;">
          ✗ Upload rejected by the server
        </div>
        <div style="color:#FCA5A5; font-size:12px; font-family:var(--font-mono);">${escapeHtml(describeApiError(e))}</div>`;
    }
  }

  openEmbeddingsFor(subjectId) {
    this.embedSubjectId = subjectId;
    this.switchView('embeddings');
  }
}

// Instantiate and expose globally
window.app = new AppController();
window.addEventListener('DOMContentLoaded', () => window.app.init());