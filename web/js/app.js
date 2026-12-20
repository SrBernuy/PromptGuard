/** Boot, routing, language and the chrome around the views. */

import { ApiError, api } from './api.js';
import { state, isAdmin, signIn, signOut, restore, clear as clearSession } from './state.js';
import { LOCALES, getLocale, initLocale, onLocaleChange, setLocale, t } from './i18n.js';
import { $, el, append, clear, toast, modal } from './ui.js';

import { analyzeView } from './views/analyze.js';
import { dashboardView } from './views/dashboard.js';
import { policiesView } from './views/policies.js';
import { visibilityView } from './views/visibility.js';
import { benchmarkView } from './views/benchmark.js';

const ROUTES = {
  analyze: { render: analyzeView, admin: false },
  dashboard: { render: dashboardView, admin: true },
  benchmark: { render: benchmarkView, admin: true },
  policies: { render: policiesView, admin: true },
  visibility: { render: visibilityView, admin: true },
};

const gate = $('#gate');
const shell = $('#shell');
const view = $('#view');

/* Theme .................................................................. */

const THEME_KEY = 'prompt-guard.theme';

function applyTheme(theme) {
  if (theme === 'light' || theme === 'dark') document.documentElement.dataset.theme = theme;
  else delete document.documentElement.dataset.theme;
}

function initTheme() {
  let saved = null;
  try {
    saved = localStorage.getItem(THEME_KEY);
  } catch { /* storage unavailable */ }
  applyTheme(saved);

  $('#theme-toggle').addEventListener('click', () => {
    const dark = document.documentElement.dataset.theme
      ? document.documentElement.dataset.theme === 'dark'
      : window.matchMedia('(prefers-color-scheme: dark)').matches;
    const next = dark ? 'light' : 'dark';
    applyTheme(next);
    try {
      localStorage.setItem(THEME_KEY, next);
    } catch { /* storage unavailable */ }
  });
}

/* Language ............................................................... */

/**
 * The switch is generated from LOCALES, so adding a language means adding a
 * catalogue file and one entry there. No markup changes.
 */
function paintLanguageSwitch(container) {
  clear(container);
  for (const entry of LOCALES) {
    container.append(el('button', {
      type: 'button',
      class: entry.code === getLocale() ? 'is-on' : '',
      lang: entry.code,
      title: entry.name,
      'aria-pressed': String(entry.code === getLocale()),
      onClick: () => setLocale(entry.code),
    }, entry.label));
  }
}

function paintLanguageSwitches() {
  ['#topbar-lang', '#gate-lang'].forEach((selector) => {
    const container = $(selector);
    if (container) paintLanguageSwitch(container);
  });
}

function initLanguage() {
  initLocale();
  paintLanguageSwitches();
  onLocaleChange(() => {
    paintLanguageSwitches();
    paintIdentity();
    if (!shell.hidden) render();
  });
}

/* Routing ................................................................ */

/**
 * `#/benchmark/ab12cd` resolves to the benchmark view with `['ab12cd']` as its
 * parameters, so a view can address one of its own records without needing a
 * router of its own. Views that take no parameters simply ignore them.
 */
function currentRoute() {
  const path = (location.hash.replace(/^#\/?/, '') || 'analyze').split('?')[0];
  const [name, ...params] = path.split('/').filter(Boolean);
  return ROUTES[name] ? { name, params } : { name: 'analyze', params: [] };
}

/** Generation counter: a view can tell whether it is still the one on screen. */
let generation = 0;

export function isCurrent(token) {
  return token === generation;
}

async function render() {
  const { name, params } = currentRoute();
  const route = ROUTES[name];
  generation += 1;
  const token = generation;

  if (route.admin && !isAdmin()) {
    location.hash = '#/analyze';
    return;
  }

  document.querySelectorAll('.nav__item').forEach((item) => {
    item.classList.toggle('is-active', item.dataset.view === name);
  });

  clear(view);
  view.append(el('div', { class: 'row muted', style: 'padding:40px 0;font-size:12.5px' },
    el('span', { class: 'spinner' }), t('common.loading')));

  try {
    const host = el('div', {});
    await route.render(host, { reload: render, params, token, isCurrent });
    if (!isCurrent(token)) return;
    clear(view);
    view.append(...host.childNodes);
  } catch (error) {
    if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
      clearSession();
      showGate(t('login.expired'));
      return;
    }
    if (!isCurrent(token)) return;
    clear(view);
    view.append(el('div', { class: 'card' },
      el('div', { class: 'callout' }, error instanceof ApiError ? error.detail : String(error))));
  }
}

/* Chrome ................................................................. */

function paintIdentity() {
  $('#user-name').textContent = state.user?.username || '';
  $('#user-role').textContent = state.user?.role || '';
  document.querySelectorAll('.admin-only').forEach((node) => { node.hidden = !isAdmin(); });
}

function showApp() {
  gate.hidden = true;
  shell.hidden = false;
  paintIdentity();
  render();
}

function showGate(message) {
  shell.hidden = true;
  gate.hidden = false;
  const error = $('#login-error');
  error.hidden = !message;
  error.textContent = message || '';
  $('#login-username').focus();
}

function initMenu() {
  const chip = $('#user-chip');
  const menu = $('#user-menu');
  const close = () => { menu.hidden = true; chip.setAttribute('aria-expanded', 'false'); };

  chip.addEventListener('click', (event) => {
    event.stopPropagation();
    menu.hidden = !menu.hidden;
    chip.setAttribute('aria-expanded', String(!menu.hidden));
  });
  document.addEventListener('click', close);
  document.addEventListener('keydown', (event) => { if (event.key === 'Escape') close(); });

  $('#menu-logout').addEventListener('click', async () => {
    close();
    await signOut();
    showGate();
  });

  $('#menu-password').addEventListener('click', () => {
    close();
    openPasswordModal();
  });
}

function openPasswordModal() {
  modal({
    title: t('password.title'),
    build: (dismiss) => {
      const current = el('input', { class: 'input', type: 'password', autocomplete: 'current-password' });
      const next = el('input', { class: 'input', type: 'password', autocomplete: 'new-password', minlength: 8 });
      const error = el('p', { class: 'gate__error', hidden: true });

      const form = el('form', {
        onSubmit: async (event) => {
          event.preventDefault();
          if (next.value.length < 8) {
            error.hidden = false;
            error.textContent = t('password.tooShort');
            return;
          }
          try {
            await api.changePassword(current.value, next.value);
            dismiss();
            toast(t('password.changed'));
            clearSession();
            showGate();
          } catch (err) {
            error.hidden = false;
            error.textContent = err instanceof ApiError ? err.detail : t('password.failed');
          }
        },
      });

      append(form, [
        el('div', { class: 'modal__body' },
          el('label', { class: 'field' }, el('span', { class: 'field__label' }, t('password.current')), current),
          el('label', { class: 'field' },
            el('span', { class: 'field__label' }, t('password.next')), next,
            el('span', { class: 'field__help' }, t('password.help'))),
          error),
        el('div', { class: 'modal__foot' },
          el('button', { class: 'btn', type: 'button', onClick: dismiss }, t('common.cancel')),
          el('button', { class: 'btn btn--primary', type: 'submit' }, t('password.title'))),
      ]);
      return form;
    },
  });
}

function initLogin() {
  $('#login-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const button = $('#login-submit');
    const error = $('#login-error');
    error.hidden = true;
    button.disabled = true;
    button.textContent = t('login.submitting');
    try {
      await signIn($('#login-username').value.trim(), $('#login-password').value);
      $('#login-password').value = '';
      showApp();
    } catch (err) {
      error.hidden = false;
      error.textContent = err instanceof ApiError ? err.detail : t('login.failed');
    } finally {
      button.disabled = false;
      button.textContent = t('login.submit');
    }
  });
}

/* Start .................................................................. */

window.addEventListener('hashchange', () => { if (!shell.hidden) render(); });
window.addEventListener('pg:refresh', () => { if (!shell.hidden) render(); });

initLanguage();
initTheme();
initLogin();
initMenu();

if (await restore()) showApp();
else showGate();
