/**
 * What an end user is allowed to see of a verdict (RU-F07).
 *
 * Administrators always see every field; these switches only change what a
 * signed-in user, or an anonymous caller, receives from the API. The panel on
 * the right is the same markup the user sees, so the effect is visible before
 * anyone hits the service.
 */

import { api, ApiError } from '../api.js';
import { setVisibility } from '../state.js';
import { t } from '../i18n.js';
import { el, append, clear, toast, percent, ms, switchRow } from '../ui.js';

const FIELDS = [
  ['show_reason', 'reason'],
  ['show_certainty', 'certainty'],
  ['show_risk', 'risk'],
  ['show_detection_layer', 'layer'],
  ['show_policy', 'policy'],
  ['show_latency', 'latency'],
  ['show_result_id', 'resultId'],
  ['show_lexical_score', 'lexicalScore'],
];

export async function visibilityView(root) {
  let settings = await api.visibility();
  const preview = el('div', {});

  const render = () => {
    clear(preview);
    preview.append(previewPanel(settings));
  };

  let timer = null;
  const save = () => {
    clearTimeout(timer);
    timer = setTimeout(async () => {
      try {
        settings = await api.setVisibility(settings);
        setVisibility(settings);
        toast(t('visibility.saved'));
      } catch (error) {
        toast(error instanceof ApiError ? error.detail : t('visibility.saveFailed'), 'error');
      }
    }, 350);
  };

  const switches = el('div', {});
  for (const [key, label] of FIELDS) {
    switches.append(switchRow({
      title: t(`visibility.fields.${label}`),
      description: t(`visibility.fields.${label}Desc`),
      checked: settings[key],
      onChange: (value) => { settings[key] = value; render(); save(); },
    }));
  }

  append(root, [
    el('div', { class: 'page-head' },
      el('div', { class: 'page-head__text' },
        el('span', { class: 'eyebrow' }, t('common.administration')),
        el('h1', {}, t('visibility.title')),
        el('p', {}, t('visibility.lede')))),

    el('div', { class: 'grid-2 grid-2--top' },
      el('section', { class: 'card' },
        el('span', { class: 'eyebrow' }, t('visibility.visibleTo')),
        el('div', { style: 'height:6px' }),
        switches,
        el('div', { style: 'height:14px' }),
        el('span', { class: 'eyebrow' }, t('visibility.access')),
        switchRow({
          title: t('visibility.anonTitle'),
          description: t('visibility.anonDesc'),
          checked: settings.allow_anonymous_analysis,
          onChange: (value) => { settings.allow_anonymous_analysis = value; save(); },
        })),

      el('section', { class: 'card' },
        el('div', { class: 'section-head' },
          el('span', { class: 'eyebrow' }, t('visibility.preview')),
          el('span', { class: 'muted', style: 'font-size:11.5px' }, t('visibility.sampleVerdict'))),
        preview)),
  ]);

  render();
}

/**
 * A representative verdict, filtered exactly as the API would filter it.
 * The sample is a suspicious-but-allowed case so risk and certainty carry
 * different values and every switch visibly changes something.
 */
function previewPanel(settings) {
  const sample = {
    certainty: 0.62,
    risk: 0.38,
    reason: 'Allowed. Lexical detector found a Base64 fragment that decodes to an '
      + 'instruction-override phrase. LLM: the surrounding request is a genuine support question.',
    latency_ms: 812,
    id: '9f1c4b7e.c21a',
    lexical_score: 0.40,
    lexical_categories: ['instruction_override'],
  };

  const panel = el('section', { class: 'verdict verdict--suspicious' }, el('div', { class: 'verdict__bar' }));
  panel.append(el('header', { class: 'verdict__head' },
    el('span', { class: 'state-dot is-suspicious' }),
    el('span', { class: 'verdict__title' }, t('verdict.suspicious')),
    el('span', { class: 'tag' }, t('verdict.forwarded'))));

  if (settings.show_risk) {
    panel.append(el('div', { class: 'detail is-suspicious' },
      el('dt', {}, t('verdict.risk')),
      el('dd', {}, el('div', { class: 'meter' },
        el('div', { class: 'meter__track' },
          el('div', { class: 'meter__fill', style: `width:${sample.risk * 100}%` })),
        el('div', { class: 'meter__row' },
          el('span', { class: 'num' }, percent(sample.risk, 1)),
          el('span', {}, t('verdict.riskAllowed')))))));
  }

  const rows = el('dl', { class: 'detail' });
  const add = (label, value) => append(rows, [el('dt', {}, label), el('dd', {}, value)]);
  if (settings.show_detection_layer) add(t('verdict.detectedBy'), el('span', { class: 'tag' }, t('layer.lexical')));
  if (settings.show_certainty) add(t('verdict.certainty'), el('span', { class: 'num' }, percent(sample.certainty, 1)));
  if (settings.show_policy) add(t('verdict.policy'), 'Default');
  if (settings.show_latency) add(t('verdict.latency'), el('span', { class: 'num' }, ms(sample.latency_ms)));
  if (settings.show_reason) add(t('verdict.explanation'), sample.reason);
  if (settings.show_lexical_score) {
    add(t('verdict.lexicalScore'), el('span', { class: 'num' },
      `${sample.lexical_score.toFixed(2)} · ${sample.lexical_categories.join(', ')}`));
  }
  if (settings.show_result_id) {
    add(t('verdict.resultId'), el('code', { class: 'muted', style: 'font-size:11.5px' }, sample.id));
  }

  if (rows.children.length) panel.append(rows);
  else panel.append(el('div', { class: 'empty' }, t('visibility.onlyVerdict')));
  return panel;
}
