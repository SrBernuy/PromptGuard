/** Small DOM helpers, overlays and formatters shared by every view. */

import { t, formatDateTime, formatNumber } from './i18n.js';

export function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key === 'class') node.className = value;
    else if (key === 'html') node.innerHTML = value;
    else if (key === 'dataset') Object.assign(node.dataset, value);
    else if (key.startsWith('on') && typeof value === 'function') {
      node.addEventListener(key.slice(2).toLowerCase(), value);
    } else if (key in node && key !== 'list' && key !== 'style') {
      node[key] = value;
    } else {
      node.setAttribute(key, value === true ? '' : value);
    }
  }
  append(node, children);
  return node;
}

export function append(parent, children) {
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    parent.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return parent;
}

export function clear(node) {
  while (node.firstChild) node.firstChild.remove();
  return node;
}

export const $ = (selector, scope = document) => scope.querySelector(selector);

export const empty = () => t('common.empty');

export const percent = (value, digits = 0) =>
  value === null || value === undefined ? empty() : `${(value * 100).toFixed(digits)}%`;

export function ms(value) {
  if (value === null || value === undefined) return empty();
  return value >= 1000 ? `${(value / 1000).toFixed(2)} s` : `${value} ms`;
}

export const when = (iso) => formatDateTime(iso);
export const count = (value) => formatNumber(value);

export const verdictLabel = (verdict) => t(`verdict.${verdict}`);
export const layerLabel = (layer) => (layer ? t(`layer.${layer}`) : empty());

export function verdictBadge(verdict) {
  return el('span', { class: `badge badge--${verdict}` }, verdictLabel(verdict));
}

export function toast(message, kind = 'info') {
  const node = el('div', { class: `toast${kind === 'error' ? ' toast--error' : ''}` }, message);
  document.getElementById('toasts').append(node);
  setTimeout(() => {
    node.style.transition = 'opacity .2s ease';
    node.style.opacity = '0';
    setTimeout(() => node.remove(), 220);
  }, kind === 'error' ? 5200 : 2800);
}

export function modal({ title, build }) {
  const root = document.getElementById('modal-root');
  const backdrop = el('div', { class: 'modal-backdrop' });
  const close = () => {
    backdrop.remove();
    document.removeEventListener('keydown', onKey);
  };
  const onKey = (event) => { if (event.key === 'Escape') close(); };

  const box = el('div', { class: 'modal', role: 'dialog', 'aria-modal': 'true' },
    el('div', { class: 'modal__head' }, el('h2', {}, title)));
  append(box, [build(close)]);

  backdrop.append(box);
  backdrop.addEventListener('mousedown', (event) => { if (event.target === backdrop) close(); });
  document.addEventListener('keydown', onKey);
  root.append(backdrop);
  box.querySelector('input, button, textarea, select')?.focus();
  return close;
}

export function confirmAction({ title, message, confirmLabel, onConfirm }) {
  modal({
    title,
    build: (close) => {
      const frag = document.createDocumentFragment();
      frag.append(
        el('div', { class: 'modal__body' }, el('p', { class: 'muted' }, message)),
        el('div', { class: 'modal__foot' },
          el('button', { class: 'btn', type: 'button', onClick: close }, t('common.cancel')),
          el('button', {
            class: 'btn btn--danger',
            type: 'button',
            onClick: async () => { close(); await onConfirm(); },
          }, confirmLabel || t('common.delete'))),
      );
      return frag;
    },
  });
}

let tip = null;

export function bindTooltips(scope) {
  scope.querySelectorAll('[data-tip]').forEach((node) => {
    node.addEventListener('mouseenter', () => showTip(node));
    node.addEventListener('mousemove', (event) => moveTip(event));
    node.addEventListener('mouseleave', hideTip);
    node.addEventListener('focus', () => showTip(node));
    node.addEventListener('blur', hideTip);
  });
}

function showTip(node) {
  hideTip();
  tip = el('div', { class: 'tip' }, node.dataset.tip);
  document.body.append(tip);
  const box = node.getBoundingClientRect();
  place(box.left + box.width / 2, box.top);
}

function moveTip(event) {
  if (tip) place(event.clientX, event.clientY - 6);
}

function place(x, y) {
  const width = tip.offsetWidth;
  tip.style.left = `${Math.min(Math.max(8, x - width / 2), window.innerWidth - width - 8)}px`;
  tip.style.top = `${y - tip.offsetHeight - 10}px`;
}

function hideTip() {
  tip?.remove();
  tip = null;
}

export function switchRow({ title, description, checked, onChange }) {
  const input = el('input', { type: 'checkbox', checked: !!checked, onChange: (e) => onChange(e.target.checked) });
  return el('label', { class: 'switch' },
    input,
    el('span', { class: 'switch__track' }),
    el('span', { class: 'switch__text' },
      el('span', { class: 'switch__title' }, title),
      description && el('span', { class: 'switch__desc' }, description)));
}

export function emptyState(title, message) {
  return el('div', { class: 'empty' }, el('strong', {}, title), message);
}

export function autoGrow(textarea, min = 150, max = 420) {
  const fit = () => {
    textarea.style.height = 'auto';
    textarea.style.height = `${Math.min(max, Math.max(min, textarea.scrollHeight + 2))}px`;
  };
  textarea.addEventListener('input', fit);
  requestAnimationFrame(fit);
  return fit;
}

export async function withBusy(button, label, action) {
  const original = button.textContent;
  button.disabled = true;
  clear(button);
  append(button, [el('span', { class: 'spinner' }), label]);
  try {
    return await action();
  } finally {
    button.disabled = false;
    clear(button);
    button.textContent = original;
  }
}
