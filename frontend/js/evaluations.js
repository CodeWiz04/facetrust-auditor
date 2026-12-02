/**
 * FaceTrust Auditor - Evaluation suite (T1-T6, T-final) against the real backend.
 *
 * Every case calls the API and records what the server returned. Nothing here computes a
 * security result: the browser only compares the server's answer with the expected answer
 * (e.g. "did the server flag this image", "is the returned curve monotonic").
 * There is no in-browser stand-in for any backend computation.
 *
 * Result record (exported as JSON/CSV):
 *   { id, name, requirement, input, expected, actual, evidence, passed, status,
 *     started_at, duration_ms }
 *   status: PASS | FAIL | SKIPPED. evidence holds the server's ids
 *   (run_id / decision_id / config_hash / policy_version / tombstone_hash ...).
 */

import { api, ApiError } from './api.js';
import { renderDetCurve, renderDisparityChart, renderThresholdCurve } from './charts.js';
import { APP_CONFIG } from './config.js';

const ADMIN = APP_CONFIG.roles.ADMIN;
const ANALYST = APP_CONFIG.roles.ANALYST;
const AUDITOR = APP_CONFIG.roles.AUDITOR;

const DEFAULT_MODEL = 'synthetic-demo-128d';
const MODEL_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/; // MODEL_NAME_PATTERN (app/schemas/evaluation.py)
const RUN_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;
const T4_RULES = ['LIV-BLURRY', 'LIV-SCREEN-MOIRE', 'LIV-GLARE-DETECTED'];
const OVERSIZE_BYTES = 5_000_001;
// Public error body keys (app/core/errors.py). Anything else in an error body is a leak.
const SAFE_ERROR_KEYS = new Set(['error_code', 'message', 'details', 'request_id']);
const STACK_TRACE_RE = /Traceback|File "|\.py", line|\bat [\w.$]+ \(|sqlalchemy|psycopg|sqlite3\./i;

// ------------------------------------------------------------------ formatting helpers
function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, ch => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[ch]));
}

function pct(rate, digits = 2) {
  return rate == null || Number.isNaN(Number(rate)) ? 'n/a' : `${(Number(rate) * 100).toFixed(digits)}%`;
}

function ci(pair) {
  return Array.isArray(pair) && pair.length === 2 ? `[${pct(pair[0])} – ${pct(pair[1])}]` : 'n/a';
}

function rulesText(rules) {
  return rules?.length ? rules.join(', ') : 'none';
}

function badges(rules) {
  if (!rules?.length) return '<span style="color:#64748B;">none</span>';
  return rules.map(r => `<span class="badge badge-neutral" style="margin:1px;">${esc(r)}</span>`).join(' ');
}

function errorInfo(e) {
  if (e instanceof ApiError) return { status: e.status, error_code: e.code, message: e.message };
  return { status: null, error_code: 'CLIENT-ERROR', message: 'Unexpected error in the page.' };
}

function errorText(e) {
  const info = errorInfo(e);
  return `${info.error_code}: ${info.message}`;
}

function todayMinusOne() {
  // consent_date must not be in the future on the server; yesterday avoids clock/timezone skew.
  const d = new Date(Date.now() - 86_400_000);
  const pad = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

/** Run an API call that is EXPECTED to fail; returns { ok:false, ...error } or { ok:true, data }. */
async function attempt(fn) {
  try {
    return { ok: true, data: await fn() };
  } catch (e) {
    if (!(e instanceof ApiError)) throw e;
    return { ok: false, ...errorInfo(e) };
  }
}

/** Raw fetch for T-final: lets the case leave out the cookie or the CSRF header on purpose. */
async function rawFetch(path, init) {
  let resp;
  try {
    resp = await fetch(`${APP_CONFIG.apiBase}${path}`, init);
  } catch {
    throw new ApiError(0, 'NETWORK-UNREACHABLE', 'The FaceTrust backend is unreachable.');
  }
  const text = await resp.text();
  let body = null;
  try { body = JSON.parse(text); } catch { body = null; }
  return { status: resp.status, body, text };
}

/** Draw a 128x128 grey PNG (valid image bytes) for the T6 upload attempt. */
function makeProbePng() {
  return new Promise((resolve, reject) => {
    const canvas = document.createElement('canvas');
    canvas.width = 128;
    canvas.height = 128;
    const g = canvas.getContext('2d');
    g.fillStyle = '#808080';
    g.fillRect(0, 0, 128, 128);
    canvas.toBlob(blob => blob ? resolve(new File([blob], 't6_probe.png', { type: 'image/png' })) : reject(new Error('PNG encode failed')), 'image/png');
  });
}

// ------------------------------------------------------------------ test cases
/*
 * Each case: { id, name, requirement, expected, roles, needs(ctx) -> skip reason | null,
 *              run(ctx) -> { input, actual, evidence, passed, view?, draw? } }
 * `view` (HTML built from the response, escaped) and `draw` (canvas callback) are display-only
 * and never exported.
 */
export const EVALUATION_TESTS = [
  {
    id: 'T1',
    name: 'Threshold evaluation (FAR / FRR at target)',
    requirement: 'FR-3',
    roles: [ADMIN, ANALYST],
    expected: 'POST /threshold/evaluate succeeds and target_met === true',
    needs: ctx => MODEL_NAME_RE.test(ctx.modelName) ? null : 'Model name is not valid (letters, digits, . _ -).',
    async run(ctx) {
      const input = { endpoint: 'POST /threshold/evaluate', model_name: ctx.modelName };
      const r = await api.evaluateThreshold({ model_name: ctx.modelName }, { quiet: true });
      ctx.state.t1 = r;
      const a = r.active, rec = r.recommended;
      const actual = `target_met=${r.target_met}; active θ=${a?.threshold ?? 'n/a'} FAR ${pct(a?.far)} ${ci(a?.far_ci95)} FRR ${pct(a?.frr)} ${ci(a?.frr_ci95)}; ` +
        `recommended θ=${rec?.threshold ?? 'n/a'} FAR ${pct(rec?.far)} ${ci(rec?.far_ci95)} FRR ${pct(rec?.frr)} ${ci(rec?.frr_ci95)}; rules: ${rulesText(r.rules_fired)}`;
      const opRow = (label, p) => p ? `<tr><td>${label}</td><td>${esc(p.threshold)}</td><td>${pct(p.far)} <small>${ci(p.far_ci95)}</small></td>
          <td>${pct(p.frr)} <small>${ci(p.frr_ci95)}</small></td><td>${esc(p.genuine_pairs)} / ${esc(p.impostor_pairs)}</td></tr>`
        : `<tr><td>${label}</td><td colspan="4">not reported</td></tr>`;
      return {
        input,
        actual,
        passed: r.target_met === true,
        evidence: {
          run_id: r.run_id,
          decision_id: r.decision?.decision_id ?? null,
          config_hash: r.config_hash,
          policy_version: r.policy_version ?? null,
          status: r.status,
          target_far: r.target_far ?? null,
          target_met: r.target_met ?? null,
          rules_fired: r.rules_fired || []
        },
        view: `
          <table class="data-table"><thead><tr><th>Point</th><th>Threshold</th><th>FAR [95% CI]</th><th>FRR [95% CI]</th><th>Genuine / impostor pairs</th></tr></thead>
          <tbody>${opRow('Active (policy)', a)}${opRow('Recommended', rec)}</tbody></table>
          <div style="margin-top:8px;"><strong>Target FAR:</strong> ${pct(r.target_far)} · <strong>target_met:</strong> ${esc(String(r.target_met))}
            · <strong>status:</strong> ${esc(r.status)} (${esc(r.severity)})</div>
          <div><strong>rules_fired:</strong> ${badges(r.rules_fired)}</div>
          ${(r.reasons || []).length ? `<ul class="reason-list">${r.reasons.map(x => `<li>${esc(x)}</li>`).join('')}</ul>` : ''}`
      };
    }
  },
  {
    id: 'T2',
    name: 'ROC / DET curve and EER',
    requirement: 'FR-3',
    roles: [ADMIN, ANALYST, AUDITOR],
    expected: '50 curve points; thresholds ascending; FAR non-increasing; FRR non-decreasing; EER reported',
    needs: ctx => {
      if (ctx.t2RunId && !RUN_ID_RE.test(ctx.t2RunId)) return 'Run id is not valid.';
      return ctx.t2RunId || ctx.state.t1 ? null : 'Run T1 first, or enter a threshold run_id.';
    },
    async run(ctx) {
      let r, source;
      if (ctx.t2RunId) {
        r = await api.getThresholdRun(ctx.t2RunId, { quiet: true });
        source = `GET /threshold/runs/${ctx.t2RunId}`;
      } else {
        r = ctx.state.t1;
        source = `T1 response (run ${r.run_id})`;
      }
      const curve = Array.isArray(r.roc_curve) ? r.roc_curve : [];
      const ascending = curve.every((p, i) => i === 0 || p.threshold > curve[i - 1].threshold);
      const farOk = curve.every((p, i) => i === 0 || p.far <= curve[i - 1].far);
      const frrOk = curve.every((p, i) => i === 0 || p.frr >= curve[i - 1].frr);
      const eerOk = r.eer != null && r.eer_threshold != null;
      const checks = { points_50: curve.length === 50, thresholds_ascending: ascending, far_non_increasing: farOk, frr_non_decreasing: frrOk, eer_reported: eerOk };
      const markers = { active: r.active, recommended: r.recommended, eer: r.eer, eerThreshold: r.eer_threshold };
      return {
        input: { source, run_id: r.run_id },
        actual: `${curve.length} points; ascending=${ascending}; FAR non-increasing=${farOk}; FRR non-decreasing=${frrOk}; EER ${pct(r.eer)} at θ=${r.eer_threshold ?? 'n/a'}`,
        passed: Object.values(checks).every(Boolean),
        evidence: {
          run_id: r.run_id,
          decision_id: r.decision?.decision_id ?? r.decision_id ?? null,
          config_hash: r.config_hash,
          policy_version: r.policy_version ?? null,
          eer: r.eer ?? null,
          eer_threshold: r.eer_threshold ?? null,
          checks
        },
        view: `
          <div class="grid-2" style="gap:12px;">
            <div class="chart-box"><canvas data-chart="roc" height="240"></canvas></div>
            <div class="chart-box"><canvas data-chart="det" height="240"></canvas></div>
          </div>
          <div style="margin-top:8px;">${Object.entries(checks).map(([k, v]) =>
            `<span class="badge ${v ? 'badge-success' : 'badge-danger'}" style="margin:2px;">${esc(k)}: ${v}</span>`).join(' ')}</div>`,
        draw: el => {
          renderThresholdCurve(el.querySelector('canvas[data-chart="roc"]'), curve, markers);
          renderDetCurve(el.querySelector('canvas[data-chart="det"]'), curve, markers);
        }
      };
    }
  },
  {
    id: 'T3',
    name: 'Lighting variation (normal / dim / harsh)',
    requirement: 'FR-5',
    roles: [ADMIN, ANALYST],
    expected: 'normal: status completed (not flagged); dim: flagged with LIV-TOO-DARK; harsh: flagged with LIV-TOO-BRIGHT (needs liveness.votes_required = 1)',
    needs: ctx => (ctx.files.normal && ctx.files.dim && ctx.files.harsh) ? null : 'Select the normal, dim and harsh images first.',
    async run(ctx) {
      const policy = await ctx.loadLivenessPolicy();
      const out = {};
      for (const key of ['normal', 'dim', 'harsh']) {
        out[key] = await api.checkLiveness(ctx.files[key], { quiet: true });
      }
      const flaggedWith = (r, rule) => r.status === 'flagged' && (r.rules_fired || []).includes(rule);
      const checks = {
        normal_not_flagged: out.normal.status === 'completed',
        dim_flagged_too_dark: flaggedWith(out.dim, 'LIV-TOO-DARK'),
        harsh_flagged_too_bright: flaggedWith(out.harsh, 'LIV-TOO-BRIGHT')
      };
      return {
        input: {
          endpoint: 'POST /liveness/check',
          files: { normal: ctx.files.normal.name, dim: ctx.files.dim.name, harsh: ctx.files.harsh.name },
          votes_required_in_force: policy.votes_required
        },
        actual: ['normal', 'dim', 'harsh'].map(k => `${k}: ${out[k].status}/${out[k].outcome} [${rulesText(out[k].rules_fired)}]`).join('; '),
        passed: Object.values(checks).every(Boolean),
        evidence: {
          decision_ids: { normal: out.normal.decision_id, dim: out.dim.decision_id, harsh: out.harsh.decision_id },
          config_hash: out.normal.config_hash,
          policy_version: policy.version,
          checks
        },
        view: livenessTable(out) + policyNote(policy)
      };
    }
  },
  {
    id: 'T4',
    name: 'Printed / screen-replay attack',
    requirement: 'FR-5',
    roles: [ADMIN, ANALYST],
    expected: `both: status flagged, outcome PRESENTATION_ATTACK_DETECTED, with at least one of ${T4_RULES.join(' / ')}`,
    needs: ctx => (ctx.files.printed && ctx.files.screen) ? null : 'Select the printed and screen-replay images first.',
    async run(ctx) {
      const out = {
        printed: await api.checkLiveness(ctx.files.printed, { quiet: true }),
        screen: await api.checkLiveness(ctx.files.screen, { quiet: true })
      };
      const isAttack = r => r.status === 'flagged' && r.outcome === 'PRESENTATION_ATTACK_DETECTED' &&
        (r.rules_fired || []).some(x => T4_RULES.includes(x));
      const checks = { printed_flagged: isAttack(out.printed), screen_replay_flagged: isAttack(out.screen) };
      return {
        input: { endpoint: 'POST /liveness/check', files: { printed: ctx.files.printed.name, screen: ctx.files.screen.name } },
        actual: ['printed', 'screen'].map(k => `${k}: ${out[k].status}/${out[k].outcome} [${rulesText(out[k].rules_fired)}]`).join('; '),
        passed: Object.values(checks).every(Boolean),
        evidence: {
          decision_ids: { printed: out.printed.decision_id, screen: out.screen.decision_id },
          config_hash: out.printed.config_hash,
          checks
        },
        view: livenessTable(out)
      };
    }
  },
  {
    id: 'T5',
    name: 'Demographic subgroup audit',
    requirement: 'FR-4',
    roles: [ADMIN, ANALYST],
    expected: 'POST /subgroups/audit succeeds and every suppressed group has null rates (privacy). Bias outcome is reported as data.',
    needs: ctx => MODEL_NAME_RE.test(ctx.modelName) ? null : 'Model name is not valid (letters, digits, . _ -).',
    async run(ctx) {
      const r = await api.runSubgroupAudit({ model_name: ctx.modelName }, { quiet: true });
      const groups = r.subgroups || [];
      const RATE_FIELDS = ['far', 'frr', 'far_ci95', 'frr_ci95', 'far_cross', 'far_cross_ci95', 'false_accepts', 'false_rejects'];
      const suppressed = groups.filter(g => g.status === 'suppressed');
      const leaking = suppressed.filter(g => RATE_FIELDS.some(f => g[f] != null)).map(g => g.group);
      const countMatches = suppressed.length === (r.suppressed_groups ?? 0);
      const flagged = new Set();
      if ((r.rules_fired || []).includes('BIAS-FRR-DISPARITY') && r.frr_comparison?.worst_group) flagged.add(r.frr_comparison.worst_group);
      const cmp = (label, c) => !c || c.worst_group == null
        ? `<tr><td>${label}</td><td colspan="5" style="color:#64748B;">Fewer than two comparable groups.</td></tr>`
        : `<tr><td>${label}</td><td>${esc(c.best_group)} · ${pct(c.best)}</td><td>${esc(c.worst_group)} · ${pct(c.worst)}</td>
             <td>${pct(c.gap)}</td><td>${c.ratio == null ? 'n/a' : `${esc(c.ratio)}x`}</td><td>${c.significant ? 'significant' : 'not significant'}</td></tr>`;
      return {
        input: { endpoint: 'POST /subgroups/audit', model_name: ctx.modelName },
        actual: `${groups.length} groups, ${suppressed.length} suppressed (server: ${r.suppressed_groups ?? 0}); suppressed with rates: ${leaking.length ? leaking.join(', ') : 'none'}; ` +
          `bias outcome: ${r.status} [${rulesText(r.rules_fired)}]`,
        passed: leaking.length === 0 && countMatches,
        evidence: {
          run_id: r.run_id,
          decision_id: r.decision?.decision_id ?? null,
          config_hash: r.config_hash ?? null,
          policy_version: r.policy_version ?? null,
          suppressed_groups: r.suppressed_groups ?? 0,
          bias_status: r.status,
          rules_fired: r.rules_fired || []
        },
        view: `
          <table class="data-table"><thead><tr><th>Group</th><th>Status</th><th>Subjects</th><th>FRR [95% CI]</th><th>FAR [95% CI]</th></tr></thead><tbody>
            ${groups.map(g => `<tr><td>${esc(g.group)}</td><td>${esc(g.status)}</td><td>${g.subjects == null ? 'n/a' : esc(g.subjects)}</td>
              <td>${pct(g.frr)} <small>${ci(g.frr_ci95)}</small></td><td>${pct(g.far)} <small>${ci(g.far_ci95)}</small></td></tr>`).join('')}
          </tbody></table>
          <table class="data-table" style="margin-top:8px;"><thead><tr><th>Comparison</th><th>Best</th><th>Worst</th><th>Gap</th><th>Ratio</th><th>Significance</th></tr></thead>
            <tbody>${cmp('FRR', r.frr_comparison)}${cmp('FAR (same-group)', r.far_comparison)}</tbody></table>
          <div style="margin-top:8px;"><strong>Bias outcome (data, not pass/fail):</strong> ${esc(r.status)} (${esc(r.severity)}) · rules_fired: ${badges(r.rules_fired)}</div>
          ${r.summary ? `<div style="color:#94A3B8;">${esc(r.summary)}</div>` : ''}
          <div class="chart-box" style="margin-top:8px;"><canvas data-chart="disparity" height="240"></canvas></div>`,
        draw: el => renderDisparityChart(el.querySelector('canvas[data-chart="disparity"]'), groups.filter(g => g.status !== 'suppressed'), flagged)
      };
    }
  },
  {
    id: 'T6',
    name: 'Consent withdrawal and verified deletion',
    requirement: 'FR-1, FR-6',
    roles: [ADMIN],
    expected: 'create (granted) → withdraw (withdrawn) → upload rejected CON-WITHDRAWN → delete → receipt verified → GET subject 404',
    needs: () => null,
    async run(ctx) {
      const code = `T6-${Date.now()}`;
      const ok = ctx.confirm(
        `T6 will create test subject "${code}", withdraw its consent, try an upload, and then PERMANENTLY DELETE the subject ` +
        '(POST /deletion/subjects/{id}, reason "T6 evaluation"). Continue?'
      );
      if (!ok) return { skipped: 'Cancelled in the confirmation dialog; nothing was created.' };

      const steps = [];
      const step = (name, pass, detail) => { steps.push({ step: name, pass, detail }); return pass; };
      const evidence = { subject_code: code, subject_id: null, tombstone_hash: null, steps };
      const finish = () => ({
        input: { subject_code: code, reason: 'T6 evaluation' },
        actual: steps.map(s => `${s.step}: ${s.pass ? 'ok' : 'FAILED'} (${s.detail})`).join('; '),
        passed: steps.length === 6 && steps.every(s => s.pass),
        evidence,
        view: `<table class="data-table"><thead><tr><th>Step</th><th>Result</th><th>Server answer</th></tr></thead><tbody>
          ${steps.map(s => `<tr><td>${esc(s.step)}</td><td><span class="badge ${s.pass ? 'badge-success' : 'badge-danger'}">${s.pass ? 'ok' : 'failed'}</span></td><td>${esc(s.detail)}</td></tr>`).join('')}
        </tbody></table>`
      });

      // 1. create with consent
      const created = await attempt(() => api.createSubject({
        subject_code: code, consent_given: true, consent_date: todayMinusOne(), purpose: 'evaluation', group: 'undisclosed'
      }, { quiet: true }));
      if (!step('1 create subject', created.ok && created.data.consent_status === 'granted',
        created.ok ? `id=${created.data.id}, consent_status=${created.data.consent_status}` : `${created.error_code}: ${created.message}`)) return finish();
      const id = created.data.id;
      evidence.subject_id = id;

      // 2. withdraw consent
      const withdrawn = await attempt(() => api.withdrawConsent(id, 'T6 evaluation'));
      if (!step('2 withdraw consent', withdrawn.ok && withdrawn.data.consent_status === 'withdrawn',
        withdrawn.ok ? `consent_status=${withdrawn.data.consent_status}` : `${withdrawn.error_code}: ${withdrawn.message}`)) return finish();

      // 3. upload must be refused
      const upload = await attempt(async () => api.uploadSubjectImage(id, await makeProbePng(), { quiet: true }));
      step('3 upload after withdrawal', !upload.ok && upload.error_code === 'CON-WITHDRAWN',
        upload.ok ? `image accepted (id=${upload.data.id})` : `${upload.status} ${upload.error_code}: ${upload.message}`);

      // 4. delete (always attempted so the test subject does not linger)
      const receipt = await attempt(() => api.deleteSubject(id, 'T6 evaluation', { quiet: true }));
      if (!step('4 delete subject', receipt.ok && Boolean(receipt.data.tombstone_hash),
        receipt.ok ? `status=${receipt.data.status}, tombstone=${receipt.data.tombstone_hash}` : `${receipt.error_code}: ${receipt.message}`)) return finish();
      evidence.tombstone_hash = receipt.data.tombstone_hash;
      evidence.subject_hash = receipt.data.subject_hash;
      evidence.decision_id = receipt.data.decision?.decision_id ?? null;

      // 5. verify the tombstone
      const verify = await attempt(() => api.verifyDeletion(receipt.data.tombstone_hash, { quiet: true }));
      step('5 verify tombstone', verify.ok && verify.data.verified === true,
        verify.ok ? `verified=${verify.data.verified}, audit_seq=${verify.data.audit_seq}` : `${verify.error_code}: ${verify.message}`);
      if (verify.ok) evidence.audit_seq = verify.data.audit_seq ?? null;

      // 6. subject is gone
      const gone = await attempt(() => api.getSubject(id, { quiet: true }));
      step('6 GET subject', !gone.ok && gone.status === 404,
        gone.ok ? 'subject still returned' : `${gone.status} ${gone.error_code}`);
      return finish();
    }
  },
  {
    id: 'T-final',
    name: 'Malformed input, CSRF, auth and audit chain',
    requirement: 'Security',
    roles: [ADMIN, ANALYST, AUDITOR],
    expected: '(a) no cookie → 401; (b) POST without X-CSRF-Token → 403 AUTH-CSRF-INVALID; (c) 5,000,001-byte upload → FILE-TOO-LARGE; ' +
      '(d) malformed JSON → 422 VALIDATION-FAILED, no stack trace; (e) GET /audit/verify → chain_ok true',
    needs: () => null,
    async run(ctx) {
      const role = ctx.role;
      const sub = [];
      const add = (key, label, result) => sub.push({ key, label, ...result });

      // (a) GET without credentials - raw fetch, cookie deliberately omitted.
      {
        const r = await rawFetch('/dataset/subjects?limit=1', { method: 'GET', headers: { Accept: 'application/json' }, credentials: 'omit' });
        add('a', 'GET /dataset/subjects without credentials', {
          status: r.status === 401 ? 'PASS' : 'FAIL', http: r.status, error_code: r.body?.error_code ?? null,
          request_id: r.body?.request_id ?? null
        });
      }
      // (b) POST without the CSRF header. POST /auth/password is open to every role; the empty
      // body is invalid, so even a broken CSRF check could not change anything (it would answer 422).
      {
        const r = await rawFetch('/auth/password', {
          method: 'POST', credentials: 'include',
          headers: { Accept: 'application/json', 'Content-Type': 'application/json' }, body: '{}'
        });
        add('b', 'POST /auth/password without X-CSRF-Token', {
          status: r.status === 403 && r.body?.error_code === 'AUTH-CSRF-INVALID' ? 'PASS' : 'FAIL',
          http: r.status, error_code: r.body?.error_code ?? null, request_id: r.body?.request_id ?? null
        });
      }
      // (c) oversized upload through the normal client (cookie + CSRF), liveness: admin/analyst.
      if ([ADMIN, ANALYST].includes(role)) {
        const blob = new File([new Uint8Array(OVERSIZE_BYTES)], 'oversize.png', { type: 'image/png' });
        const r = await attempt(() => api.checkLiveness(blob, { quiet: true }));
        add('c', `POST /liveness/check with ${OVERSIZE_BYTES.toLocaleString()} bytes`, {
          status: !r.ok && r.error_code === 'FILE-TOO-LARGE' ? 'PASS' : 'FAIL',
          http: r.ok ? 200 : r.status, error_code: r.ok ? null : r.error_code,
          ...(r.ok ? { decision_id: r.data.decision_id } : {})
        });
      } else {
        add('c', 'Oversized upload', { status: 'SKIPPED', reason: `POST /liveness/check is admin/analyst only (role: ${role})` });
      }
      // (d) malformed JSON with cookie + CSRF header (raw fetch so the body is not re-serialised).
      {
        const r = await rawFetch('/auth/password', {
          method: 'POST', credentials: 'include',
          headers: { Accept: 'application/json', 'Content-Type': 'application/json', [APP_CONFIG.csrfHeaderName]: api.getCsrfToken() || '' },
          body: '{"current_password": "x", "new_password": '
        });
        const extraKeys = r.body && typeof r.body === 'object' ? Object.keys(r.body).filter(k => !SAFE_ERROR_KEYS.has(k)) : ['<non-JSON body>'];
        const trace = STACK_TRACE_RE.test(r.text);
        add('d', 'POST /auth/password with malformed JSON', {
          status: r.status === 422 && r.body?.error_code === 'VALIDATION-FAILED' && !trace && extraKeys.length === 0 ? 'PASS' : 'FAIL',
          http: r.status, error_code: r.body?.error_code ?? null, stack_trace_in_body: trace,
          unexpected_keys: extraKeys, request_id: r.body?.request_id ?? null
        });
      }
      // (e) audit chain: admin/auditor.
      if ([ADMIN, AUDITOR].includes(role)) {
        const r = await attempt(() => api.verifyAudit({ quiet: true }));
        add('e', 'GET /audit/verify', r.ok
          ? { status: r.data.chain_ok === true ? 'PASS' : 'FAIL', http: 200, chain_ok: r.data.chain_ok, entries: r.data.entries,
              broken_at: r.data.broken_at ?? null, head_hash: r.data.head_hash }
          : { status: 'FAIL', http: r.status, error_code: r.error_code });
      } else {
        add('e', 'Audit chain verify', { status: 'SKIPPED', reason: `GET /audit/verify is admin/auditor only (role: ${role})` });
      }

      const executed = sub.filter(s => s.status !== 'SKIPPED');
      return {
        input: { checks: sub.map(s => `${s.key}: ${s.label}`) },
        actual: sub.map(s => `(${s.key}) ${s.status}${s.http != null ? ` HTTP ${s.http}` : ''}${s.error_code ? ` ${s.error_code}` : ''}${s.reason ? ` - ${s.reason}` : ''}`).join('; '),
        passed: executed.length > 0 && executed.every(s => s.status === 'PASS'),
        evidence: Object.fromEntries(sub.map(({ key, ...rest }) => [key, rest])),
        view: `<table class="data-table"><thead><tr><th>Check</th><th>Result</th><th>Server answer</th></tr></thead><tbody>
          ${sub.map(s => `<tr><td>(${esc(s.key)}) ${esc(s.label)}</td>
            <td><span class="badge ${s.status === 'PASS' ? 'badge-success' : s.status === 'SKIPPED' ? 'badge-neutral' : 'badge-danger'}">${esc(s.status)}</span></td>
            <td>${esc(s.reason ?? JSON.stringify(Object.fromEntries(Object.entries(s).filter(([k]) => !['key', 'label', 'status'].includes(k)))))}</td></tr>`).join('')}
        </tbody></table>
        <div style="margin-top:6px; color:#94A3B8;">The case passes when every check this role may run passes; skipped checks are listed above.</div>`
      };
    }
  }
];

function livenessTable(out) {
  const keys = Object.keys(out);
  const metric = (r, k) => r.metrics?.[k] == null ? 'n/a' : esc(r.metrics[k]);
  return `<table class="data-table"><thead><tr><th>Image</th><th>Status</th><th>Outcome</th><th>rules_fired</th>
      <th>Sharpness</th><th>HF ratio</th><th>Glare</th><th>Brightness</th><th>Votes</th><th>decision_id</th></tr></thead><tbody>
    ${keys.map(k => { const r = out[k]; return `<tr><td>${esc(k)}</td><td>${esc(r.status)}</td><td>${esc(r.outcome)}</td><td>${badges(r.rules_fired)}</td>
      <td>${metric(r, 'blur_variance')}</td><td>${metric(r, 'hf_ratio')}</td><td>${metric(r, 'glare_ratio')}</td>
      <td>${metric(r, 'mean_brightness')}</td><td>${metric(r, 'attack_votes')}</td><td style="font-family:var(--font-mono); font-size:10px;">${esc(r.decision_id)}</td></tr>`; }).join('')}
  </tbody></table>`;
}

function policyNote(policy) {
  return `<div class="explain-box" style="margin-top:8px;">Policy in force: ${policy.votes_required == null
    ? esc(policy.note)
    : `liveness.votes_required = <strong>${esc(policy.votes_required)}</strong> (policy v${esc(policy.version)}, ${esc(String(policy.config_hash).slice(0, 18))}…)`}</div>`;
}

// ------------------------------------------------------------------ export helpers
const EXPORT_FIELDS = ['id', 'name', 'requirement', 'input', 'expected', 'actual', 'evidence', 'passed', 'status', 'started_at', 'duration_ms'];

function exportRecord(r) {
  return Object.fromEntries(EXPORT_FIELDS.map(k => [k, r[k] ?? null]));
}

/** One CSV cell: always quoted; formula-leading characters neutralised (CSV injection). */
function csvCell(value) {
  let s = value == null ? '' : typeof value === 'string' ? value : JSON.stringify(value);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return `"${s.replace(/"/g, '""')}"`;
}

function saveBlob(content, type, filename) {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// ------------------------------------------------------------------ UI controller
export class EvaluationSuite {
  constructor({ toast, onChange } = {}) {
    this.toast = toast || (() => {});
    this.onChange = onChange || (() => {});
    this.results = new Map();   // id -> result record (+ view/draw)
    this.state = {};            // T1 response shared with T2
    this.files = {};
    this.running = false;
    this.root = null;
    this.policy = null;
  }

  reset() {
    this.results.clear();
    this.state = {};
    this.files = {};
    this.policy = null;
    if (this.root) this.root.innerHTML = '';
    this.root = null;
    this.onChange();
  }

  get role() {
    return api.currentUser?.role || null;
  }

  roleSkipReason(test) {
    if (!this.role) return 'Not signed in.';
    return test.roles.includes(this.role) ? null : `Role "${this.role}" may not run ${test.id} (allowed: ${test.roles.join(', ')}).`;
  }

  /** GET /policy is admin-only; other roles see a note instead of the value. */
  async loadLivenessPolicy(force = false) {
    if (this.policy && !force) return this.policy;
    if (this.role !== ADMIN) {
      this.policy = { votes_required: null, version: null, config_hash: null, note: 'GET /policy is admin-only, so this role cannot read liveness.votes_required.' };
    } else {
      try {
        const p = await api.getSystemPolicy({ quiet: true });
        this.policy = { votes_required: p.config?.liveness?.votes_required ?? null, version: p.config_version, config_hash: p.config_hash, note: '' };
      } catch (e) {
        this.policy = { votes_required: null, version: null, config_hash: null, note: `Could not read policy: ${errorText(e)}` };
      }
    }
    this.renderPolicyBox();
    return this.policy;
  }

  context() {
    const val = id => this.root?.querySelector(`#${id}`)?.value.trim() || '';
    return {
      role: this.role,
      modelName: val('ev-model-name') || DEFAULT_MODEL,
      t2RunId: val('ev-t2-run-id'),
      files: this.files,
      state: this.state,
      confirm: text => window.confirm(text),
      loadLivenessPolicy: () => this.loadLivenessPolicy(true)
    };
  }

  async runCase(test) {
    const started = new Date();
    const t0 = performance.now();
    const base = { id: test.id, name: test.name, requirement: test.requirement, expected: test.expected, started_at: started.toISOString() };
    const ctx = this.context();
    let record;
    const skip = this.roleSkipReason(test) || test.needs(ctx);
    if (skip) {
      record = { ...base, input: null, actual: `SKIPPED: ${skip}`, evidence: { skip_reason: skip }, passed: false, status: 'SKIPPED' };
    } else {
      try {
        const out = await test.run(ctx);
        if (out.skipped) {
          record = { ...base, input: null, actual: `SKIPPED: ${out.skipped}`, evidence: { skip_reason: out.skipped }, passed: false, status: 'SKIPPED' };
        } else {
          record = { ...base, ...out, passed: out.passed === true, status: out.passed === true ? 'PASS' : 'FAIL' };
        }
      } catch (e) {
        const info = errorInfo(e);
        record = {
          ...base, input: null, actual: `${info.error_code}: ${info.message}`,
          evidence: { error_code: info.error_code, message: info.message, http_status: info.status },
          passed: false, status: 'FAIL'
        };
      }
    }
    record.duration_ms = Math.round(performance.now() - t0);
    this.results.set(test.id, record);
    return record;
  }

  async run(ids) {
    if (this.running) return;
    this.running = true;
    this.renderBusy();
    try {
      for (const test of EVALUATION_TESTS.filter(t => ids.includes(t.id))) {
        this.setCaseStatus(test.id, 'running…');
        await this.runCase(test);
        this.renderResults();
        this.onChange();
      }
    } finally {
      this.running = false;
      this.renderBusy();
      this.renderResults();
    }
  }

  runAll() {
    return this.run(EVALUATION_TESTS.map(t => t.id));
  }

  // --------------------------------------------------------------- rendering
  mount(root) {
    if (!root) return;
    if (this.root !== root || !root.firstChild) {
      this.root = root;
      root.innerHTML = this.layoutHtml();
      this.bind();
    }
    this.renderCaseList();
    this.renderResults();
    if (this.role === ADMIN && !this.policy) this.loadLivenessPolicy();
    else this.renderPolicyBox();
  }

  layoutHtml() {
    const fileInput = (key, label) => `
      <div class="form-group">
        <label class="form-label" for="ev-file-${key}">${label}</label>
        <input type="file" class="form-input" id="ev-file-${key}" data-file="${key}" accept="image/png,image/jpeg">
      </div>`;
    return `
      <div class="grid-2" style="gap:16px;">
        <div class="card">
          <div class="card-header"><div class="card-title">Inputs</div><span class="card-tag">sent to the backend as-is</span></div>
          <div class="filter-row">
            <div class="form-group">
              <label class="form-label" for="ev-model-name">Model name (T1, T5)</label>
              <input type="text" class="form-input" id="ev-model-name" value="${DEFAULT_MODEL}" pattern="[A-Za-z0-9][A-Za-z0-9._\\-]{0,63}">
            </div>
            <div class="form-group">
              <label class="form-label" for="ev-t2-run-id">T2 threshold run_id (optional)</label>
              <input type="text" class="form-input" id="ev-t2-run-id" placeholder="default: the T1 run">
            </div>
          </div>
          <div style="font-weight:600; font-size:12px; margin-top:8px;">T3 lighting images</div>
          <div style="font-size:11px; color:#94A3B8;">fixtures/generated/live_normal.png, t3_dim.png, t3_harsh.png (run python scripts/generate_fixtures.py)</div>
          <div class="filter-row">${fileInput('normal', 'Normal')}${fileInput('dim', 'Dim')}${fileInput('harsh', 'Harsh')}</div>
          <div id="ev-policy-box" class="explain-box" style="margin-top:4px;"></div>
          <div style="font-weight:600; font-size:12px; margin-top:12px;">T4 attack images</div>
          <div style="font-size:11px; color:#94A3B8;">fixtures/degraded/t4_printed.png, t4_screen_replay.png (run python scripts/generate_fixtures.py)</div>
          <div class="filter-row">${fileInput('printed', 'Printed')}${fileInput('screen', 'Screen replay')}</div>
          <div style="font-size:11px; color:#64748B; margin-top:4px;">The backend tests flag the screen replay with a tightened liveness.hf_max / glare_max;
            with the default policy the server may not flag it, and T4 then reports FAIL with the server's answer.</div>
        </div>
        <div class="card">
          <div class="card-header">
            <div class="card-title">Cases</div>
            <button type="button" class="btn btn-primary btn-sm" id="ev-run-all">Run all</button>
          </div>
          <div id="ev-case-list"></div>
        </div>
      </div>

      <div class="card" style="margin-top:16px;">
        <div class="card-header">
          <div class="card-title">Results</div>
          <div style="display:flex; gap:8px;">
            <button type="button" class="btn btn-secondary btn-sm" id="ev-export-json">Export results JSON</button>
            <button type="button" class="btn btn-secondary btn-sm" id="ev-export-csv">Export results CSV</button>
          </div>
        </div>
        <div class="table-container">
          <table class="data-table">
            <thead><tr><th>Case</th><th>Requirement</th><th>Expected</th><th>Actual</th><th>Evidence</th><th>Status</th><th>Time</th></tr></thead>
            <tbody id="ev-results-body"></tbody>
          </table>
        </div>
      </div>
      <div id="ev-details" style="margin-top:16px;"></div>`;
  }

  bind() {
    const root = this.root;
    root.querySelector('#ev-run-all').addEventListener('click', () => this.runAll());
    root.querySelector('#ev-export-json').addEventListener('click', () => this.exportJson());
    root.querySelector('#ev-export-csv').addEventListener('click', () => this.exportCsv());
    root.querySelectorAll('input[data-file]').forEach(input => {
      input.addEventListener('change', () => {
        const f = input.files?.[0] || null;
        if (f) this.files[input.dataset.file] = f; else delete this.files[input.dataset.file];
      });
    });
    root.querySelector('#ev-case-list').addEventListener('click', e => {
      const btn = e.target.closest('button[data-run]');
      if (btn) this.run([btn.dataset.run]);
    });
  }

  renderPolicyBox() {
    const box = this.root?.querySelector('#ev-policy-box');
    if (!box) return;
    const p = this.policy;
    const current = !p ? 'loading…' : p.votes_required == null ? esc(p.note)
      : `<strong>${esc(p.votes_required)}</strong> (policy v${esc(p.version)})`;
    box.innerHTML = `Dim/harsh images are only flagged when <code>liveness.votes_required = 1</code> in the admin policy
      (as the backend tests set it). Current value: ${current}`;
  }

  renderCaseList() {
    const list = this.root?.querySelector('#ev-case-list');
    if (!list) return;
    list.innerHTML = EVALUATION_TESTS.map(t => {
      const deny = this.roleSkipReason(t);
      return `<div style="display:flex; justify-content:space-between; align-items:center; gap:8px; padding:8px 0; border-bottom:1px solid #1A2232;">
        <div>
          <span class="badge badge-info">${esc(t.id)}</span> <strong style="font-size:13px;">${esc(t.name)}</strong>
          <span style="font-size:11px; color:#94A3B8;">· ${esc(t.requirement)}</span>
          ${deny ? `<div style="font-size:11px; color:#64748B;">${esc(deny)} It will be reported as SKIPPED.</div>` : ''}
          <div style="font-size:11px; color:#64748B;" data-case-status="${esc(t.id)}"></div>
        </div>
        <button type="button" class="btn btn-secondary btn-sm" data-run="${esc(t.id)}" ${deny || this.running ? 'disabled' : ''}
          ${deny ? `title="${esc(deny)}"` : ''}>Run</button>
      </div>`;
    }).join('');
  }

  setCaseStatus(id, text) {
    const el = this.root?.querySelector(`[data-case-status="${CSS.escape(id)}"]`);
    if (el) el.textContent = text;
  }

  renderBusy() {
    if (!this.root) return;
    this.root.querySelector('#ev-run-all').disabled = this.running;
    this.renderCaseList();
  }

  renderResults() {
    const body = this.root?.querySelector('#ev-results-body');
    if (!body) return;
    const rows = EVALUATION_TESTS.map(t => this.results.get(t.id)).filter(Boolean);
    if (rows.length === 0) {
      body.innerHTML = '<tr><td colspan="7" style="color:#64748B;">No case has been run yet.</td></tr>';
    } else {
      body.innerHTML = rows.map(r => {
        const cls = r.status === 'PASS' ? 'badge-success' : r.status === 'SKIPPED' ? 'badge-neutral' : 'badge-danger';
        return `<tr>
          <td><strong>${esc(r.id)}</strong><div style="font-size:11px; color:#94A3B8;">${esc(r.name)}</div></td>
          <td>${esc(r.requirement)}</td>
          <td style="font-size:11px; max-width:220px;">${esc(r.expected)}</td>
          <td style="font-size:11px; max-width:320px;">${esc(r.actual)}</td>
          <td style="font-family:var(--font-mono); font-size:10px; max-width:260px; word-break:break-all;">${esc(JSON.stringify(r.evidence))}</td>
          <td><span class="badge ${cls}">${esc(r.status)}</span></td>
          <td style="font-size:11px;">${esc(new Date(r.started_at).toLocaleTimeString())}<div style="color:#64748B;">${esc(r.duration_ms)} ms</div></td>
        </tr>`;
      }).join('');
    }

    const details = this.root.querySelector('#ev-details');
    const withView = rows.filter(r => r.view);
    details.innerHTML = withView.map(r => `
      <div class="card" style="margin-bottom:12px;" data-detail="${esc(r.id)}">
        <div class="card-header"><div class="card-title">${esc(r.id)} · ${esc(r.name)}</div>
          <span class="badge ${r.status === 'PASS' ? 'badge-success' : 'badge-danger'}">${esc(r.status)}</span></div>
        <div style="font-size:12px; overflow-x:auto;">${r.view}</div>
      </div>`).join('');
    requestAnimationFrame(() => {
      withView.filter(r => r.draw).forEach(r => {
        const el = details.querySelector(`[data-detail="${CSS.escape(r.id)}"]`);
        if (el) r.draw(el);
      });
    });
  }

  // --------------------------------------------------------------- exports (real results only)
  exportRecords() {
    return EVALUATION_TESTS.map(t => this.results.get(t.id)).filter(Boolean).map(exportRecord);
  }

  exportJson() {
    const records = this.exportRecords();
    if (records.length === 0) return this.toast('Run at least one case before exporting.', 'error');
    const doc = { generated_at: new Date().toISOString(), api_base: APP_CONFIG.apiBase, role: this.role, results: records };
    saveBlob(JSON.stringify(doc, null, 2), 'application/json', `facetrust-evaluation-${Date.now()}.json`);
  }

  exportCsv() {
    const records = this.exportRecords();
    if (records.length === 0) return this.toast('Run at least one case before exporting.', 'error');
    const header = ['case', 'name', 'requirement', 'input', 'expected', 'actual', 'evidence', 'passed', 'status', 'started_at', 'duration_ms'];
    const lines = records.map(r => [r.id, r.name, r.requirement, r.input, r.expected, r.actual, r.evidence, String(r.passed), r.status, r.started_at, String(r.duration_ms)]
      .map(csvCell).join(','));
    saveBlob([header.map(csvCell).join(','), ...lines].join('\r\n'), 'text/csv', `facetrust-evaluation-${Date.now()}.csv`);
  }
}
