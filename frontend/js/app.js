/**
 * FaceTrust Auditor - Main Application Controller
 * Wires reactive UI, telemetry, charts, role-based views, and security workflows
 */

import { api, describeApiError } from './api.js';
import { renderDetCurve, renderDisparityChart, renderThresholdCurve } from './charts.js';
import { APP_CONFIG } from './config.js';
import { computeConfigHash } from './engine.js';
import { EVALUATION_TESTS } from './evaluations.js';
import { Icons } from './icons.js';
import { downloadCsvEvaluation, downloadJsonReport, generateSanitizedAuditPackage } from './reports.js';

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
    this.activeConfig = JSON.parse(JSON.stringify(APP_CONFIG.defaults));
    this.currentConfigHash = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    this.evaluationResults = [];
    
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
  }

  async init() {
    this.injectIcons();
    this.bindEvents();
    this.bindAuthUI();

    // Compute initial config hash
    this.currentConfigHash = await computeConfigHash(this.activeConfig);

    // Subscribe to API store updates
    api.subscribe(() => this.updateTelemetryAndState());
    api.on('unauthorized', () => this.showAuthView('Your session has ended. Please sign in again.'));
    api.on('toast', ({ kind, text }) => this.showToast(text, kind));
    api.on('connectivity', online => this.setOfflineBanner(!online));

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
    this.evaluationResults = [];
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
      el.classList.toggle('active', el.getAttribute('data-view') === viewId);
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
    }
  }

  updateTelemetryAndState() {
    // Update Telemetry Header Status
    const backendStatusEl = document.getElementById('backend-status-pill');
    if (backendStatusEl) {
      if (api.isBackendOnline) {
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

    const chainStatus = api.verifyAuditChain();
    const chainPill = document.getElementById('audit-chain-pill');
    if (chainPill) {
      if (chainStatus.valid) {
        chainPill.innerHTML = `<span class="status-dot active"></span> Chain Valid (${chainStatus.checked_count} blocks)`;
      } else {
        chainPill.innerHTML = `<span class="status-dot danger"></span> Tamper Detected at Seq #${chainStatus.broken_at_seq}!`;
      }
    }

    // Update Sidebar Badges
    const subBadge = document.getElementById('sidebar-subject-count');
    if (subBadge) subBadge.innerText = api.localSubjects.length;

    const auditBadge = document.getElementById('sidebar-audit-count');
    if (auditBadge) auditBadge.innerText = api.localAuditLog.length;
  }

  // --- View 1: Dashboard Overview ---
  renderDashboard() {
    const subjects = api.localSubjects;
    const grantedCount = subjects.filter(s => s.consent_status === "granted").length;
    const withdrawnCount = subjects.filter(s => s.consent_status === "withdrawn").length;
    const auditCount = api.localAuditLog.length;
    const chainStatus = api.verifyAuditChain();

    const dSubjects = document.getElementById('dash-stat-subjects');
    if (dSubjects) dSubjects.innerText = grantedCount;
    const dWithdrawn = document.getElementById('dash-stat-withdrawn');
    if (dWithdrawn) dWithdrawn.innerText = withdrawnCount;
    const dAudit = document.getElementById('dash-stat-audit');
    if (dAudit) dAudit.innerText = auditCount;
    const dChain = document.getElementById('dash-stat-chain');
    if (dChain) {
      dChain.innerText = chainStatus.valid ? "100% INTACT" : "TAMPERED";
      dChain.style.color = chainStatus.valid ? "var(--accent-emerald)" : "var(--accent-crimson)";
    }

    // Mini recent audit ticker
    const recentAuditBox = document.getElementById('dash-recent-audit');
    if (recentAuditBox) {
      const recent = [...api.localAuditLog].reverse().slice(0, 5);
      recentAuditBox.innerHTML = recent.map(e => `
        <div style="display:flex; justify-content:space-between; align-items:center; padding:8px 0; border-bottom:1px solid var(--border-subtle); font-size:12px;">
          <div>
            <span class="badge badge-info" style="font-size:10px;">SEQ #${e.seq}</span>
            <strong style="margin-left:6px; color:#F1F5F9;">${e.event}</strong>
          </div>
          <span style="font-family:var(--font-mono); font-size:11px; color:#64748B;">${new Date(e.created_at).toLocaleTimeString()}</span>
        </div>
      `).join('');
    }

    this.loadPolicy();
    this.loadLatestResults();
    this.loadDashboardHistory();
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
          ${fallback ? `<div style="font-size:11px; color:var(--accent-amber);">Fallback descriptor - face-recognition backend not installed; not a biometric model.</div>` : ''}`;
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
        box.textContent = `Embedding extracted with ${meta.model_name} v${meta.model_version} (${meta.vector_dim}-d) and stored encrypted.`;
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
    const select = document.getElementById('deletion-subject-select');
    if (select) {
      select.innerHTML = api.localSubjects
        .filter(s => s.consent_status === 'granted')
        .map(s => `<option value="${escapeHtml(s.id)}">${escapeHtml(s.subject_code)} (${escapeHtml(s.group)})</option>`)
        .join('');
    }
  }

  // --- View 8: Evaluation Suite (T1-T6, T-final) ---
  async runAllEvaluations() {
    if (!api.can('evaluation.run')) {
      this.showToast('Not permitted.', 'error');
      return;
    }
    const container = document.getElementById('evaluation-results-list');
    if (container) {
      container.innerHTML = `<div style="padding:20px; text-align:center; color:#94A3B8;">Executing test fixtures...</div>`;
    }

    const results = [];
    for (const test of EVALUATION_TESTS) {
      try {
        results.push(await test.run());
      } catch (e) {
        results.push({
          id: test.id,
          name: test.name,
          expected: test.description,
          actual: `Error: ${e?.code ? `${e.code}: ${e.message}` : 'test could not complete'}`,
          evidence: { error_code: e?.code ?? null },
          passed: false
        });
      }
    }
    this.evaluationResults = results;
    this.renderEvaluationView();
  }

  renderEvaluationView() {
    const container = document.getElementById('evaluation-results-list');
    if (!container) return;

    container.innerHTML = this.evaluationResults.map(t => `
      <div style="background:#121722; border:1px solid ${t.passed ? '#243046' : 'rgba(239, 68, 68, 0.4)'}; border-radius:10px; padding:16px; margin-bottom:12px;">
        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
          <div style="display:flex; align-items:center; gap:8px;">
            <span class="badge ${t.passed ? 'badge-success' : 'badge-danger'}">${t.id}</span>
            <strong style="color:#F1F5F9; font-size:14px;">${t.name}</strong>
          </div>
          <span class="badge ${t.passed ? 'badge-success' : 'badge-danger'}">${t.passed ? 'PASS' : 'FAIL'}</span>
        </div>
        <div style="font-size:12px; color:#94A3B8; margin-bottom:6px;"><strong>Expected:</strong> ${t.expected}</div>
        <div style="font-size:12px; color:#CBD5E1; margin-bottom:8px;"><strong>Actual:</strong> ${t.actual}</div>
        <div style="background:#0B0E14; border:1px solid #1A2232; border-radius:6px; padding:8px 12px; font-family:var(--font-mono); font-size:11px; color:#64748B;">
          Evidence: ${JSON.stringify(t.evidence)}
        </div>
      </div>
    `).join('');
  }

  // --- View 9: Audit Trail & Hash Chain ---
  renderAuditView() {
    const tbody = document.getElementById('audit-table-body');
    if (!tbody) return;

    tbody.innerHTML = api.localAuditLog.map(e => `
      <tr>
        <td><span class="badge badge-info">#${e.seq}</span></td>
        <td><strong style="color:#F1F5F9;">${e.event}</strong></td>
        <td><span class="badge badge-neutral">${e.actor_role}</span></td>
        <td style="font-family:var(--font-mono); font-size:10px; color:#64748B;" title="${e.prev_hash}">
          ${e.prev_hash.substring(0, 14)}...
        </td>
        <td style="font-family:var(--font-mono); font-size:10px; color:var(--accent-cyan);" title="${e.entry_hash}">
          ${e.entry_hash.substring(0, 14)}...
        </td>
        <td style="font-family:var(--font-mono); font-size:11px; color:#94A3B8;">
          ${new Date(e.created_at).toLocaleTimeString()}
        </td>
        <td>
          <button class="btn btn-secondary btn-sm" onclick="window.app.tamperEntry(${e.seq})">Simulate Tamper</button>
        </td>
      </tr>
    `).join('');
  }

  tamperEntry(seq) {
    api.tamperLogEntry(seq);
    this.updateTelemetryAndState();
    this.renderAuditView();
    alert(`Entry #${seq} payload was modified. Observe the Hash Chain verification status turning RED.`);
  }

  verifyChainManually() {
    const status = api.verifyAuditChain();
    if (status.valid) {
      alert(`Cryptographic Hash Chain Verified: 100% INTACT across ${status.checked_count} consecutive blocks.\nHead Hash: ${status.headHash}`);
    } else {
      alert(`SECURITY ALERT: Cryptographic Chain Broken at Sequence #${status.broken_at_seq}!\n${status.reason}`);
    }
  }

  // --- View 10: Reports View ---
  renderReportsView() {
    const report = generateSanitizedAuditPackage(this.activeConfig, this.evaluationResults);
    const previewBox = document.getElementById('report-json-preview');
    if (previewBox) {
      previewBox.innerText = JSON.stringify(report, null, 2);
    }
  }

  exportJson() {
    const report = generateSanitizedAuditPackage(this.activeConfig, this.evaluationResults);
    downloadJsonReport(report);
  }

  exportCsv() {
    downloadCsvEvaluation(this.evaluationResults);
  }

  // --- View 11: Policy Editor (Admin Only) ---
  renderPolicyView() {
    const container = document.getElementById('policy-tunables-container');
    if (!container) return;

    const keys = Object.keys(APP_CONFIG.tunableRanges);
    const canEditPolicy = api.can('policy.write');
    container.innerHTML = keys.map(k => {
      const meta = APP_CONFIG.tunableRanges[k];
      let currentVal;
      if (k.startsWith("liveness.")) {
        const subKey = k.replace("liveness.", "");
        currentVal = this.activeConfig.liveness[subKey];
      } else {
        currentVal = this.activeConfig[k];
      }

      return `
        <div style="background:#171E2C; border:1px solid #243046; border-radius:8px; padding:14px; margin-bottom:12px;">
          <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:4px;">
            <strong style="color:#F1F5F9; font-size:13px;">${meta.label}</strong>
            <span class="badge badge-info" style="font-family:var(--font-mono);">${k}</span>
          </div>
          <div style="font-size:11px; color:#64748B; margin-bottom:10px;">${meta.desc}</div>
          <div style="display:flex; align-items:center; gap:12px;">
            <input type="number" step="${meta.step}" min="${meta.min}" max="${meta.max}" value="${currentVal}"
              id="input-tunable-${k.replace('.', '-')}" class="form-input" style="max-width:140px; font-family:var(--font-mono);">
            <button class="btn btn-secondary btn-sm" onclick="window.app.applyTunable('${k}')" ${canEditPolicy ? '' : 'disabled title="Admin only"'}>Save Tunable</button>
          </div>
        </div>
      `;
    }).join('');
  }

  async applyTunable(key) {
    if (!api.can('policy.write')) {
      this.showToast('Not permitted.', 'error');
      return;
    }

    const input = document.getElementById(`input-tunable-${key.replace('.', '-')}`);
    if (!input) return;

    const newVal = parseFloat(input.value);
    let oldVal;
    if (key.startsWith("liveness.")) {
      const subKey = key.replace("liveness.", "");
      oldVal = this.activeConfig.liveness[subKey];
      this.activeConfig.liveness[subKey] = newVal;
    } else {
      oldVal = this.activeConfig[key];
      this.activeConfig[key] = newVal;
    }

    this.activeConfig.config_version++;
    this.currentConfigHash = await computeConfigHash(this.activeConfig);

    // Record CONFIG_CHANGED event in audit log (FR-3, Page 2)
    api.addAuditEntry({
      event: "CONFIG_CHANGED",
      actor_id: api.currentUser.id,
      actor_role: "admin",
      payload: {
        key,
        old_value: oldVal,
        new_value: newVal,
        new_config_version: this.activeConfig.config_version,
        new_config_hash: this.currentConfigHash
      }
    });

    this.updateTelemetryAndState();
    alert(`Configuration Updated: ${key} = ${newVal}. Version bumped to v${this.activeConfig.config_version}. Audit event appended.`);
  }

  // Modal actions
  openRegisterModal() {
    const err = document.getElementById('reg-error');
    if (err) err.hidden = true;
    document.getElementById('modal-register-subject')?.classList.add('active');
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
