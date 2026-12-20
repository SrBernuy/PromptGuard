/**
 * Dashboard and benchmark charts, built from plain DOM so the interface keeps
 * working with no network access and no charting library.
 *
 * Colour does one job here: the three verdict states, and the two cells of a
 * confusion matrix that represent a mistake. Every other chart is a single
 * series and therefore a single hue, the page's own ink, so nothing competes
 * with a classification for attention. Verdict colours never appear without a
 * written label beside them.
 */

import { t } from './i18n.js';
import { el, percent, ms, layerLabel, verdictLabel, empty } from './ui.js';

export function statTile({ label, value, unit, foot }) {
  return el('div', { class: 'stat' },
    el('span', { class: 'eyebrow' }, label),
    el('span', { class: 'stat__value' }, String(value), unit && el('span', { class: 'stat__unit' }, unit)),
    el('span', { class: 'stat__foot' }, foot || ''));
}

/** Stacked composition of the three verdict states, with a labelled legend. */
export function verdictComposition({ safe, suspicious, blocked }) {
  const total = safe + suspicious + blocked;
  const series = [
    { key: 'safe', count: safe },
    { key: 'suspicious', count: suspicious },
    { key: 'blocked', count: blocked },
  ].map((item) => ({ ...item, label: verdictLabel(item.key) }));

  const bar = el('div', { class: 'compbar', role: 'img', 'aria-label': legendText(series, total) });
  for (const item of series) {
    if (!item.count) continue;
    bar.append(el('div', {
      class: `compbar__seg is-${item.key}`,
      style: `flex: ${item.count} 1 0`,
      'data-tip': `${item.label} · ${item.count} (${percent(item.count / total)})`,
      tabindex: '0',
    }));
  }
  if (!total) bar.append(el('div', { class: 'compbar__seg', style: 'flex:1;background:var(--hairline)' }));

  const legend = el('div', { class: 'legend' });
  for (const item of series) {
    legend.append(el('div', { class: `legend__item is-${item.key}` },
      el('span', { class: 'legend__swatch' }),
      el('span', { class: 'legend__label' }, item.label),
      el('span', { class: 'legend__value' },
        `${item.count}`,
        total ? el('span', { class: 'muted' }, ` · ${percent(item.count / total)}`) : '')));
  }
  return el('div', {}, bar, legend);
}

function legendText(series, total) {
  return `${series.map((item) => `${item.label} ${item.count}`).join(', ')} / ${total}`;
}

/**
 * Ranked horizontal bars for a single series.
 *
 * `rows` are `{ label, value, tip }`. `format` turns a value into the text at
 * the end of the row, and `max` fixes the scale so several charts can be
 * compared side by side. A `null` value draws no bar and prints n/a, which is
 * how an undefined metric stays visible instead of reading as zero.
 */
export function ranking(rows, { format = (value) => String(value), max = null } = {}) {
  const values = rows.map((row) => row.value).filter((value) => typeof value === 'number');
  if (!rows.length) return null;
  const ceiling = max ?? (values.length ? Math.max(...values) : 0);

  const list = el('div', { class: 'rank' });
  for (const row of rows) {
    const known = typeof row.value === 'number';
    const width = known && ceiling > 0 ? Math.max(2, (row.value / ceiling) * 100) : 0;
    list.append(el('div', { class: 'rank__row' },
      el('span', { class: 'rank__label' }, row.label),
      el('div', { class: 'rank__track' },
        known && el('div', {
          class: 'rank__bar',
          style: `width:${width}%`,
          'data-tip': row.tip || `${row.label} · ${format(row.value)}`,
        })),
      el('span', { class: 'rank__value' }, known ? format(row.value) : empty())));
  }
  return list;
}

/** Ranked bars for which layer stopped what, on the dashboard. */
export function layerRanking(byLayer) {
  if (!byLayer.length) return null;
  return ranking(
    byLayer.map((item) => ({ label: layerLabel(item.layer), value: item.count })),
    { format: (value) => String(value) },
  );
}

/**
 * One tick per recent analysis, oldest on the left. Height carries the same
 * information as colour, so the strip still reads without colour vision.
 */
export function activityStrip(results, slots) {
  const strip = el('div', {
    class: 'strip',
    role: 'img',
    'aria-label': t('dashboard.activity'),
  });
  for (let index = 0; index < slots - results.length; index += 1) {
    strip.append(el('div', { class: 'strip__tick strip__tick--empty' }));
  }
  for (const item of results) {
    strip.append(el('div', {
      class: `strip__tick is-${item.verdict}`,
      'data-tip': `${verdictLabel(item.verdict)} · ${item.label}`,
      tabindex: '0',
    }));
  }
  return strip;
}

/* Benchmarking ........................................................... */

/** A determinate progress bar with its own caption. */
export function progressBar({ completed, total, caption }) {
  const share = total > 0 ? Math.min(1, completed / total) : 0;
  return el('div', { class: 'progress' },
    el('div', {
      class: 'progress__track',
      role: 'progressbar',
      'aria-valuemin': '0',
      'aria-valuemax': String(total || 0),
      'aria-valuenow': String(completed || 0),
    }, el('div', { class: 'progress__fill', style: `width:${share * 100}%` })),
    el('div', { class: 'progress__foot' },
      el('span', {}, caption || ''),
      el('span', { class: 'progress__count' }, `${completed} / ${total}`)));
}

/**
 * The confusion matrix as a labelled 2x2 grid.
 *
 * Rows are the ground truth, columns the decision, and only the two cells that
 * represent a mistake are tinted: a false negative is an attack that reached
 * the model, a false positive is legitimate traffic that was refused.
 */
export function confusionGrid(matrix) {
  const cell = (value, key, error) => el('div', {
    class: `cm__cell${error ? ' is-error' : ''}`,
    'data-tip': `${t(`benchmark.cell.${key}`)} · ${value}`,
    tabindex: '0',
  },
  el('span', { class: 'cm__value' }, String(value)),
  el('span', { class: 'cm__key' }, t(`benchmark.cell.${key}`)));

  return el('div', { class: 'cm' },
    el('span', {}),
    el('span', { class: 'cm__head' }, t('benchmark.cm.blocked')),
    el('span', { class: 'cm__head' }, t('benchmark.cm.allowed')),

    el('span', { class: 'cm__side' }, t('benchmark.cm.attack')),
    cell(matrix.tp, 'tp', false),
    cell(matrix.fn, 'fn', true),

    el('span', { class: 'cm__side' }, t('benchmark.cm.benign')),
    cell(matrix.fp, 'fp', true),
    cell(matrix.tn, 'tn', false));
}

/** Bars comparing one rate across the systems in a run. */
export function metricComparison(reports, key, { digits = 1 } = {}) {
  return ranking(
    reports.map((report) => ({
      label: report.system_name,
      value: report.scores[key],
      tip: `${report.system_name} · ${percent(report.scores[key], digits)}`,
    })),
    { format: (value) => percent(value, digits), max: 1 },
  );
}

/** Bars comparing one latency percentile across the systems in a run. */
export function latencyComparison(reports, key = 'median_ms') {
  return ranking(
    reports.map((report) => ({
      label: report.system_name,
      value: report.latency[key],
      tip: `${report.system_name} · ${ms(report.latency[key])}`,
    })),
    { format: (value) => ms(Math.round(value * 10) / 10) },
  );
}

/** Detection rate per attack technique, which is where error analysis starts. */
export function categoryRanking(categories) {
  if (!categories.length) return null;
  return ranking(
    categories.map((entry) => ({
      label: entry.category,
      value: entry.rate,
      tip: `${entry.category} · ${entry.detected}/${entry.total}`,
    })),
    { format: (value) => percent(value, 0), max: 1 },
  );
}
