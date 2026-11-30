/**
 * FaceTrust Auditor - Main Application Controller
 * Wires reactive UI, telemetry, charts, role-based views, and security workflows
 */

import { api } from './api.js';
import { renderDisparityChart, renderLivenessMeters, renderThresholdCurve, renderVectorHeatmap } from './charts.js';
import { APP_CONFIG } from './config.js';
import {
  calculateThresholdCurves,
  compareVectors,
  computeConfigHash,
  computeSubgroupBiasMetrics,
  evaluateLivenessCues,
  generateSyntheticEmbedding,
  preValidateImageFile,
  sha256
} from './engine.js';
import { EVALUATION_TESTS } from './evaluations.js';
import { Icons } from './icons.js';
import { downloadCsvEvaluation, downloadJsonReport, generateSanitizedAuditPackage } from './reports.js';
import { getBenchmarkBiasDataset, SPOOF_TEST_SCENARIOS } from './samples.js';

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, ch => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[ch]));
}

class AppController {
  constructor() {
    this.activeView = "dashboard";
    this.activeConfig = JSON.parse(JSON.stringify(APP_CONFIG.defaults));
    this.currentConfigHash = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    this.evaluationResults = [];
    
    // Probe & Gallery Embeddings State
    this.probeEmbedding = generateSyntheticEmbedding("sha256:4a8b79e2c10b4290f1190bc117a221f7cba00192e8fa01726a2bc417081eefaa");
    this.galleryEmbedding = generateSyntheticEmbedding("sha256:4a8b79e2c10b4290f1190bc117a221f7cba00192e8fa01726a2bc417081eefaa", 1);
    
    // Selected Liveness Scenario
    this.activeLivenessScenario = SPOOF_TEST_SCENARIOS[0];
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

    // Threshold range slider in FR-3
    const thresholdSlider = document.getElementById('threshold-slider');
    const thresholdValDisplay = document.getElementById('threshold-val-display');
    if (thresholdSlider) {
      thresholdSlider.addEventListener('input', (e) => {
        const val = parseFloat(e.target.value);
        if (thresholdValDisplay) thresholdValDisplay.innerText = val.toFixed(2);
        this.activeConfig.match_threshold = val;
        this.renderThresholdView();
      });
    }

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
      });
    }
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
      configHashEl.innerText = this.currentConfigHash.substring(0, 15) + "...";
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
  }

  // --- View 2: Consented Dataset Management (FR-1) ---
  renderDatasetView() {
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

  // --- View 3: Biometric Embeddings (FR-2) ---
  renderEmbeddingsView() {
    const probeCanvas = document.getElementById('probe-heatmap-canvas');
    const galleryCanvas = document.getElementById('gallery-heatmap-canvas');
    if (probeCanvas) renderVectorHeatmap(probeCanvas, this.probeEmbedding);
    if (galleryCanvas) renderVectorHeatmap(galleryCanvas, this.galleryEmbedding);

    const match = compareVectors(this.probeEmbedding, this.galleryEmbedding);
    const threshold = this.activeConfig.match_threshold;
    const isAccepted = match.cosine >= threshold;

    const scoreDisplay = document.getElementById('embed-cosine-score');
    if (scoreDisplay) scoreDisplay.innerText = match.cosine.toFixed(4);

    const distDisplay = document.getElementById('embed-euclid-dist');
    if (distDisplay) distDisplay.innerText = match.euclidean.toFixed(4);

    const decisionBox = document.getElementById('embed-decision-box');
    if (decisionBox) {
      decisionBox.className = `explain-box ${isAccepted ? 'success' : 'danger'}`;
      decisionBox.innerHTML = `
        <div style="font-weight:700; font-size:13px; color:${isAccepted ? 'var(--accent-emerald)' : 'var(--accent-crimson)'};">
          ${isAccepted ? 'MATCH ACCEPTED (ALLOW)' : 'MATCH REJECTED (DENY)'}
        </div>
        <div style="margin-top:4px; color:#CBD5E1;">
          Cosine Similarity <strong>${match.cosine.toFixed(4)}</strong> is ${isAccepted ? '>=' : '<'} Operating Threshold <strong>${threshold.toFixed(2)}</strong>.
          Model: <code>facenet:1.0.0</code> (128-d encrypted vector). Decision is fully explainable and reproducible.
        </div>
      `;
    }
  }

  // --- View 4: Threshold Tuning & ROC (FR-3) ---
  renderThresholdView() {
    const canvas = document.getElementById('threshold-roc-canvas');
    const threshold = this.activeConfig.match_threshold;
    const { curveData, currentOperatingPoint, eer } = calculateThresholdCurves(threshold);

    if (canvas) renderThresholdCurve(canvas, curveData, currentOperatingPoint, eer);

    const farDisplay = document.getElementById('thresh-far-val');
    if (farDisplay) farDisplay.innerText = `${(currentOperatingPoint.far * 100).toFixed(2)}%`;

    const frrDisplay = document.getElementById('thresh-frr-val');
    if (frrDisplay) frrDisplay.innerText = `${(currentOperatingPoint.frr * 100).toFixed(2)}%`;

    const eerDisplay = document.getElementById('thresh-eer-val');
    if (eerDisplay) eerDisplay.innerText = `${(eer.rate * 100).toFixed(2)}% (θ = ${eer.threshold})`;
  }

  // --- View 5: Subgroup Bias Auditing (FR-4) ---
  renderSubgroupsView() {
    const dataset = getBenchmarkBiasDataset();
    const threshold = this.activeConfig.match_threshold;
    const minGroupN = this.activeConfig.min_group_n;
    const metrics = computeSubgroupBiasMetrics(dataset, threshold, minGroupN);

    const canvas = document.getElementById('subgroup-chart-canvas');
    if (canvas) renderDisparityChart(canvas, metrics.subgroups);

    const dispDisplay = document.getElementById('subgroup-disparity-ratio');
    if (dispDisplay) {
      dispDisplay.innerText = `${metrics.disparityRatio}x`;
      dispDisplay.style.color = metrics.biasFlagged ? "var(--accent-crimson)" : "var(--accent-emerald)";
    }

    const maxFnrDisplay = document.getElementById('subgroup-max-fnr');
    if (maxFnrDisplay) maxFnrDisplay.innerText = `${metrics.maxFnr}%`;

    const minFnrDisplay = document.getElementById('subgroup-min-fnr');
    if (minFnrDisplay) minFnrDisplay.innerText = `${metrics.minFnr}%`;
  }

  // --- View 6: Presentation Attack Detection (FR-5) ---
  renderLivenessView() {
    const scenario = this.activeLivenessScenario;
    const result = evaluateLivenessCues(scenario.cues, this.activeConfig.liveness);

    const meterContainer = document.getElementById('liveness-meters-container');
    if (meterContainer) renderLivenessMeters(meterContainer, result.details);

    const outcomeBox = document.getElementById('liveness-decision-box');
    if (outcomeBox) {
      outcomeBox.className = `explain-box ${result.isSpoof ? 'danger' : 'success'}`;
      outcomeBox.innerHTML = `
        <div style="font-weight:700; font-size:14px; color:${result.isSpoof ? 'var(--accent-crimson)' : 'var(--accent-emerald)'};">
          ${result.isSpoof ? 'PRESENTATION ATTACK DETECTED (SPOOF REJECTED)' : 'GENUINE LIVE FACE (VERIFIED)'}
        </div>
        <div style="margin-top:6px; color:#CBD5E1;">
          <strong>Votes Against:</strong> ${result.votesAgainst} of ${result.votesRequired} required to flag.
        </div>
        <ul style="margin-top:6px; padding-left:18px; color:#94A3B8;">
          ${result.reasons.map(r => `<li>${r}</li>`).join('')}
        </ul>
      `;
    }
  }

  setLivenessScenario(scenarioId) {
    const scenario = SPOOF_TEST_SCENARIOS.find(s => s.id === scenarioId);
    if (scenario) {
      this.activeLivenessScenario = scenario;
      this.renderLivenessView();
    }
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
    document.getElementById('modal-register-subject')?.classList.add('active');
  }

  async submitRegisterSubject() {
    const code = document.getElementById('reg-subject-code').value.trim();
    const date = document.getElementById('reg-consent-date').value;
    const purpose = document.getElementById('reg-purpose').value;
    const group = document.getElementById('reg-group').value;

    if (!code || !date) {
      alert("Please enter subject identifier and consent date.");
      return;
    }

    try {
      await api.createSubject({
        subject_code: code,
        consent_given: true,
        consent_date: date,
        purpose,
        group
      });
    } catch {
      return; // error toast already shown; keep the dialog open
    }

    document.querySelectorAll('.modal-backdrop').forEach(m => m.classList.remove('active'));
    this.renderDatasetView();
  }

  async triggerWithdrawConsent(subjectId) {
    if (!confirm("Confirm Privacy-Preserving Deletion (FR-6)?\nBiometric embeddings and images will be irreversibly zeroized, and a tombstone record will be appended to the tamper-evident audit log.")) {
      return;
    }
    if (!subjectId) return;
    try {
      await api.withdrawConsent(subjectId);
      this.showToast('Consent withdrawn.', 'success');
    } catch {
      return; // error toast already shown
    }
    this.renderDatasetView();
    this.renderDeletionView();
  }

  async handleFileSelect(event) {
    const file = event.target.files?.[0];
    if (!file) return;

    const resultBox = document.getElementById('upload-validation-result');
    if (!resultBox) return;

    resultBox.style.display = 'block';
    resultBox.innerHTML = `<div style="font-size:12px; color:#94A3B8;">Analyzing magic bytes and header dimensions...</div>`;

    const validation = await preValidateImageFile(file);
    if (validation.isValid) {
      resultBox.className = 'explain-box success';
      resultBox.innerHTML = `
        <div style="font-weight:700; font-size:13px; color:var(--accent-emerald); margin-bottom:4px;">
          ✓ Image Validation Passed (Server Specification Met)
        </div>
        <div style="color:#CBD5E1; font-size:12px; margin-bottom:6px;">
          Format: <strong>${validation.detectedType.toUpperCase()}</strong> • Dimensions: <strong>${validation.width}x${validation.height} px</strong> • Size: <strong>${(validation.sizeBytes / 1024).toFixed(1)} KB</strong>
        </div>
        <div style="font-family:var(--font-mono); font-size:11px; color:#64748B; word-break:break-all;">
          Input SHA-256 Hash: ${validation.inputHash}<br>
          Status: Ready for EXIF stripping and AES-Fernet encryption at rest.
        </div>
      `;
    } else {
      resultBox.className = 'explain-box danger';
      resultBox.innerHTML = `
        <div style="font-weight:700; font-size:13px; color:var(--accent-crimson); margin-bottom:4px;">
          ✗ Image Validation Failed (Input Rejected by Security Policy)
        </div>
        <ul style="padding-left:18px; color:#FCA5A5; font-size:12px;">
          ${validation.issues.map(i => `<li><strong>${i.code}:</strong> ${i.message}</li>`).join('')}
        </ul>
      `;
    }
  }
}

// Instantiate and expose globally
window.app = new AppController();
window.addEventListener('DOMContentLoaded', () => window.app.init());
