/**
 * Translation layer.
 */

import { en } from './locales/en.js';
import { es } from './locales/es.js';

export const LOCALES = [
  { code: 'en', label: 'EN', name: 'English' },
  { code: 'es', label: 'ES', name: 'Español' },
];

const CATALOGS = { en, es };
const FALLBACK = 'en';
const KEY = 'prompt-guard.locale';
const listeners = new Set();

let locale = FALLBACK;

function stored() {
  try { return localStorage.getItem(KEY); } catch { return null; }
}

function supported(code) {
  return LOCALES.some((entry) => entry.code === code);
}

export function detectLocale() {
  const saved = stored();
  if (supported(saved)) return saved;
  const preferred = (navigator.languages || [navigator.language || ''])
    .map((tag) => String(tag).slice(0, 2).toLowerCase())
    .find(supported);
  return preferred || FALLBACK;
}

export const getLocale = () => locale;

export function setLocale(next) {
  if (!supported(next) || next === locale) return locale;
  locale = next;
  try { localStorage.setItem(KEY, next); } catch { /* private browsing */ }
  document.documentElement.lang = next;
  applyStatic();
  listeners.forEach((listener) => listener(locale));
  return locale;
}

export function initLocale() {
  locale = detectLocale();
  document.documentElement.lang = locale;
  applyStatic();
  return locale;
}

export function onLocaleChange(listener) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

function resolve(catalog, path) {
  return path.split('.').reduce((node, part) => (node == null ? undefined : node[part]), catalog);
}

export function t(path, vars) {
  const value = resolve(CATALOGS[locale], path) ?? resolve(CATALOGS[FALLBACK], path);
  if (typeof value !== 'string') return path;
  if (!vars) return value;
  return value.replace(/\{(\w+)\}/g, (match, name) => (name in vars ? String(vars[name]) : match));
}

const ATTRIBUTES = [
  ['data-i18n-placeholder', 'placeholder'],
  ['data-i18n-title', 'title'],
  ['data-i18n-aria-label', 'aria-label'],
];

export function applyStatic(scope = document) {
  scope.querySelectorAll('[data-i18n]').forEach((node) => {
    node.textContent = t(node.dataset.i18n);
  });
  for (const [dataAttribute, target] of ATTRIBUTES) {
    scope.querySelectorAll(`[${dataAttribute}]`).forEach((node) => {
      node.setAttribute(target, t(node.getAttribute(dataAttribute)));
    });
  }
}

export function formatDateTime(iso) {
  if (!iso) return t('common.empty');
  return new Date(iso).toLocaleString(locale, {
    day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit',
  });
}

export function formatNumber(value) {
  return Number(value).toLocaleString(locale);
}
