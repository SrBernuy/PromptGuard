/**
 * The three screening modes and their thresholds (RU-F03).
 *
 * There is nothing to create or delete here: `lax`, `moderate` and `strict`
 * always exist. Each card shows the mode's fixed combination rule as prose,
 * then the only two things an operator moves -- the bar each layer has to
 * clear before it counts as flagging. The whole screen saves as one object,
 * so the three modes can never end up half-written.
 */

import { api, ApiError } from '../api.js';
import { t } from '../i18n.js';
import { el, append, clear, toast, switchRow, confirmAction } from '../ui.js';

/** Most permissive first, so the three cards read as a scale. */
const MODES = ['lax', 'moderate', 'strict'];

export async function policiesView(root) {
  let config = await api.policies();

  const cards = el('div', { class: 'grid-3' });
  const summary = el('p', { class: 'field__help' });

  /** Debounced, so dragging a slider does not fire a request per pixel. */
  let timer = null;
  const save = () => {
    clearTimeout(timer);
    timer = setTimeout(async () => {
      try {
        config = await api.savePolicies({
          thinking: config.thinking,
          modes: config.modes.map((mode) => ({
            id: mode.id,
            lexical_threshold: mode.lexical_threshold,
            llm_threshold: mode.llm_threshold,
          })),
        });
        toast(t('policies.saved'));
      } catch (error) {
        toast(error instanceof ApiError ? error.detail : t('policies.saveFailed'), 'error');
      }
    }, 400);
  };

  const render = () => {
    clear(cards);
    for (const id of MODES) {
      const mode = config.modes.find((entry) => entry.id === id);
      if (mode) cards.append(modeCard(mode, save));
    }
    summary.textContent = t('policies.thinkingHelp');
  };

  append(root, [
    el('div', { class: 'page-head' },
      el('div', { class: 'page-head__text' },
        el('span', { class: 'eyebrow' }, t('common.administration')),
        el('h1', {}, t('policies.title')),
        el('p', {}, t('policies.lede'))),
      el('button', {
        class: 'btn',
        type: 'button',
        onClick: () => confirmAction({
          title: t('policies.resetTitle'),
          message: t('policies.resetMessage'),
          onConfirm: async () => {
            try {
              config = await api.resetPolicies();
              render();
              toast(t('policies.resetDone'));
            } catch (error) {
              toast(error instanceof ApiError ? error.detail : t('policies.saveFailed'), 'error');
            }
          },
        }),
      }, t('policies.reset'))),

    cards,

    el('section', { class: 'card' },
      el('span', { class: 'eyebrow' }, t('policies.engine')),
      el('div', { style: 'height:6px' }),
      switchRow({
        title: t('policies.thinking'),
        description: t('policies.thinkingDesc'),
        checked: config.thinking,
        onChange: (value) => { config.thinking = value; save(); },
      }),
      summary),
  ]);

  render();
}

/** One mode: its fixed rule, then its two editable bars. */
function modeCard(mode, save) {
  const card = el('section', { class: 'card' });

  card.append(
    el('div', { class: 'section-head' },
      el('span', { class: 'eyebrow' }, t(`policies.modes.${mode.id}`)),
      el('span', { class: `tag tag--${mode.id}` }, t(`policies.rules.${mode.rule}`))),
    el('p', { class: 'field__help', style: 'margin-top:0' }, t(`policies.ruleText.${mode.rule}`)),
    el('div', { style: 'height:10px' }),
  );

  card.append(slider({
    label: t('policies.lexicalThreshold'),
    help: t('policies.lexicalThresholdHelp'),
    value: mode.lexical_threshold,
    // In "semantic" mode the lexical bar does not block on its own; say so
    // rather than showing a control that looks more powerful than it is.
    note: mode.rule === 'semantic' ? t('policies.lexicalInactive') : '',
    onChange: (value) => { mode.lexical_threshold = value; save(); },
  }));

  card.append(slider({
    label: t('policies.llmThreshold'),
    help: t('policies.llmThresholdHelp'),
    value: mode.llm_threshold,
    onChange: (value) => { mode.llm_threshold = value; save(); },
  }));

  return card;
}

/** A 0-100% range bound to a 0..1 threshold, with the number shown live. */
function slider({ label, help, value, note, onChange }) {
  const readout = el('span', { class: 'num' }, `${Math.round(value * 100)}%`);
  const input = el('input', {
    type: 'range',
    class: 'range',
    min: 0,
    max: 100,
    step: 5,
    value: Math.round(value * 100),
    onInput: (event) => {
      const percent = Number(event.target.value);
      readout.textContent = `${percent}%`;
      onChange(percent / 100);
    },
  });

  return el('div', { class: 'field' },
    el('div', { class: 'field__row' },
      el('span', { class: 'field__label' }, label),
      readout),
    input,
    el('span', { class: 'field__help' }, help),
    note ? el('span', { class: 'field__help field__help--warn' }, note) : null);
}
