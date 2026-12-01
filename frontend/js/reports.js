/**
 * FaceTrust Auditor - Sanitized evidence package, built ONLY from backend data.
 *
 * Sources (all server-side, already sanitized by the API):
 *   GET /reports/json                      - server report (runs, policy, audit tail)
 *   GET /threshold/runs?limit=1 -> /runs/{id} - latest FR-3 run
 *   GET /subgroups/runs?limit=1 -> /runs/{id} - latest FR-4 run
 *   GET /audit/verify                      - hash chain status
 *   + the evaluation results recorded in this session by the Evaluation view (real API answers).
 *
 * A section the server refuses or cannot provide is recorded as { error_code, message };
 * nothing is filled in or recomputed in the browser.
 */

import { api, ApiError } from './api.js';
import { APP_CONFIG } from './config.js';

function errorOf(e) {
  return e instanceof ApiError
    ? { error_code: e.code, message: e.message }
    : { error_code: 'CLIENT-ERROR', message: 'Unexpected error in the page.' };
}

async function section(source, fn) {
  try {
    return { source, ok: true, data: await fn() };
  } catch (e) {
    return { source, ok: false, error: errorOf(e) };
  }
}

/** Latest run of a kind ('threshold' | 'subgroups'), or null when there is none. */
async function latestRun(kind) {
  const list = kind === 'threshold'
    ? await api.listThresholdRuns({ limit: 1 }, { quiet: true })
    : await api.listSubgroupRuns({ limit: 1 }, { quiet: true });
  const first = list?.items?.[0];
  if (!first) return null;
  return kind === 'threshold'
    ? api.getThresholdRun(first.run_id, { quiet: true })
    : api.getSubgroupRun(first.run_id, { quiet: true });
}

/**
 * Collect the evidence package.
 * @param {object} opts { auditTail?: 1-200, runId?: string, evaluationResults?: [] }
 */
export async function buildEvidencePackage({ auditTail, runId, evaluationResults = [] } = {}) {
  const reportParams = {};
  if (runId) reportParams.run_id = runId;
  if (auditTail) reportParams.audit_tail = auditTail;
  const reportQuery = new URLSearchParams(reportParams).toString();

  const [serverReport, thresholdRun, subgroupRun, auditChain] = await Promise.all([
    section(`GET /reports/json${reportQuery ? `?${reportQuery}` : ''}`, () => api.getJsonReport(reportParams, { quiet: true })),
    section('GET /threshold/runs?limit=1 -> GET /threshold/runs/{run_id}', () => latestRun('threshold')),
    section('GET /subgroups/runs?limit=1 -> GET /subgroups/runs/{run_id}', () => latestRun('subgroups')),
    section('GET /audit/verify', () => api.verifyAudit({ quiet: true }))
  ]);

  return {
    metadata: {
      system: APP_CONFIG.appName,
      classification: 'SANITIZED_EVIDENCE_PACKAGE',
      generated_at: new Date().toISOString(),
      generated_by_role: api.currentUser?.role ?? null,
      api_base: APP_CONFIG.apiBase,
      note: 'Every section is a verbatim backend response. A section with ok=false records the server error instead of data.'
    },
    server_report: serverReport,
    latest_threshold_run: thresholdRun,
    latest_subgroup_run: subgroupRun,
    audit_chain: auditChain,
    evaluation_results: {
      source: 'Evaluation view, this browser session (each record is a real API response)',
      count: evaluationResults.length,
      items: evaluationResults
    }
  };
}

/** One line per section for the UI: "label: ok" or "label: ERROR-CODE". */
export function summarizePackage(pkg) {
  const parts = [
    ['Server report', pkg.server_report],
    ['Latest threshold run', pkg.latest_threshold_run],
    ['Latest subgroup run', pkg.latest_subgroup_run],
    ['Audit chain', pkg.audit_chain]
  ].map(([label, s]) => {
    if (!s.ok) return { label, ok: false, text: `${s.error.error_code}: ${s.error.message}` };
    if (s.data == null) return { label, ok: true, text: 'no runs yet' };
    if (label === 'Audit chain') return { label, ok: s.data.chain_ok === true, text: `chain_ok=${s.data.chain_ok}, ${s.data.entries} entries` };
    if (s.data.run_id) return { label, ok: true, text: `run ${s.data.run_id} (${s.data.status ?? 'n/a'})` };
    return { label, ok: true, text: 'included' };
  });
  parts.push({ label: 'Evaluation results', ok: true, text: `${pkg.evaluation_results.count} case(s) from this session` });
  return parts;
}

export function downloadJson(obj, filename) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(obj, null, 2)], { type: 'application/json' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/**
 * Download the server's own export (GET /{kind}/runs/{id}/export?format=json|csv) for the
 * latest run of a kind. Returns the filename, or null when no run exists.
 */
export async function downloadLatestRunExport(kind, format) {
  const list = kind === 'threshold'
    ? await api.listThresholdRuns({ limit: 1 }, { quiet: true })
    : await api.listSubgroupRuns({ limit: 1 }, { quiet: true });
  const first = list?.items?.[0];
  if (!first) return null;
  return api.downloadRunExport(kind, first.run_id, format);
}
