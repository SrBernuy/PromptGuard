/**
 * Thin wrapper over the Prompt Guard REST API.
 *
 * The interface is served by the same FastAPI process, so every path is
 * same-origin and no CORS configuration is needed.
 */

import { t } from './i18n.js';

let token = null;

export function setToken(value) {
  token = value || null;
}

export class ApiError extends Error {
  constructor(status, detail) {
    super(detail);
    this.status = status;
    this.detail = detail;
  }
}

async function request(path, { method = 'GET', body, auth = true } = {}) {
  const headers = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (auth && token) headers.Authorization = `Bearer ${token}`;

  let response;
  try {
    response = await fetch(path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, t('errors.unreachable'));
  }

  if (response.status === 204) return null;

  const text = await response.text();
  let payload = null;
  if (text) {
    try {
      payload = JSON.parse(text);
    } catch {
      payload = null;
    }
  }

  if (!response.ok) {
    const detail = payload && payload.detail;
    throw new ApiError(
      response.status,
      describe(detail) || t('errors.request', { status: response.status }),
    );
  }
  return payload;
}

/** FastAPI validation errors arrive as a list of objects; flatten them. */
function describe(detail) {
  if (!detail) return '';
  if (typeof detail === 'string') return detail;
  if (Array.isArray(detail)) return detail.map((item) => item.msg || String(item)).join('; ');
  return String(detail);
}

/**
 * Fetch a file behind the session token and hand it to the browser.
 *
 * Exports are authenticated, so a plain link cannot reach them: the response is
 * read into a blob and offered through a temporary anchor instead.
 */
export async function download(path, fallbackName = 'download') {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;

  let response;
  try {
    response = await fetch(path, { headers });
  } catch {
    throw new ApiError(0, t('errors.unreachable'));
  }
  if (!response.ok) {
    throw new ApiError(response.status, t('errors.request', { status: response.status }));
  }

  const blob = await response.blob();
  const disposition = response.headers.get('Content-Disposition') || '';
  const match = /filename="?([^";]+)"?/.exec(disposition);
  const name = match ? match[1] : fallbackName;

  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = name;
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
  return name;
}

export const api = {
  // Authentication
  login: (username, password) =>
    request('/auth/login', { method: 'POST', body: { username, password }, auth: false }),
  me: () => request('/auth/me'),
  logout: () => request('/auth/logout', { method: 'POST' }),
  changePassword: (current_password, new_password) =>
    request('/auth/password', { method: 'POST', body: { current_password, new_password } }),

  // Analysis
  analyze: (prompt, policy_id) =>
    request('/analyses', { method: 'POST', body: { prompt, policy_id } }),
  availablePolicies: () => request('/policies/available'),
  visibility: () => request('/visibility'),

  // Administration
  stats: () => request('/stats'),
  history: (limit = 25) => request(`/results?limit=${limit}`),
  config: () => request('/config'),
  setVisibility: (settings) => request('/visibility', { method: 'PUT', body: settings }),

  policies: () => request('/policies'),
  savePolicies: (config) => request('/policies', { method: 'PUT', body: config }),
  resetPolicies: () => request('/policies/reset', { method: 'POST' }),

  // Benchmarking (OE6)
  corpora: () => request('/benchmarks/corpora'),
  importCorpus: (corpus) => request('/benchmarks/corpora', { method: 'POST', body: corpus }),
  deleteCorpus: (id) => request(`/benchmarks/corpora/${id}`, { method: 'DELETE' }),
  corpusSamples: (id, limit = 12) =>
    request(`/benchmarks/corpora/${id}/samples?limit=${limit}`),

  benchmarkSystems: () => request('/benchmarks/systems'),
  benchmarkRuns: () => request('/benchmarks/runs'),
  benchmarkRun: (id) => request(`/benchmarks/runs/${id}`),
  startBenchmark: (options) => request('/benchmarks/runs', { method: 'POST', body: options }),
  cancelBenchmark: (id) => request(`/benchmarks/runs/${id}/cancel`, { method: 'POST' }),
  deleteBenchmark: (id) => request(`/benchmarks/runs/${id}`, { method: 'DELETE' }),
  exportBenchmark: (id, format) =>
    download(`/benchmarks/runs/${id}/export?format=${format}`, `benchmark-${id}.${format}`),
};
