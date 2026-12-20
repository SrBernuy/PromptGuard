/** Usage statistics and the most recent requests (RU-F08). */

import { api } from '../api.js';
import { t } from '../i18n.js';
import {
  el, append, percent, ms, when, count, bindTooltips, emptyState, verdictBadge, layerLabel, empty,
} from '../ui.js';
import { statTile, verdictComposition, layerRanking, activityStrip } from '../charts.js';

/**
 * The activity strip always shows this many slots, so the width of the chart
 * means "the last 40 analyses" whether or not that many have happened yet.
 */
const WINDOW = 40;
const TABLE_ROWS = 20;

export async function dashboardView(root) {
  const [stats, history] = await Promise.all([
    api.stats(),
    api.history(WINDOW).catch(() => []),
  ]);

  const safe = Math.max(0, stats.allowed - stats.suspicious);

  append(root, [
    el('div', { class: 'page-head' },
      el('div', { class: 'page-head__text' },
        el('span', { class: 'eyebrow' }, t('dashboard.eyebrow')),
        el('h1', {}, t('dashboard.title')),
        el('p', {}, t('dashboard.lede'))),
      el('button', {
        class: 'btn btn--sm',
        type: 'button',
        onClick: () => window.dispatchEvent(new CustomEvent('pg:refresh')),
      }, t('common.refresh'))),

    el('div', { class: 'grid-4' },
      statTile({
        label: t('dashboard.analyses'),
        value: count(stats.analyses),
        foot: t('dashboard.analysesFoot'),
      }),
      statTile({
        label: t('dashboard.blocked'),
        value: percent(stats.block_rate, 1),
        foot: t('dashboard.blockedFoot', { blocked: stats.blocked, total: stats.analyses || 0 }),
      }),
      statTile({
        label: t('dashboard.latency'),
        value: stats.average_latency_ms.toFixed(0),
        unit: 'ms',
        foot: t('dashboard.latencyFoot'),
      }),
      statTile({
        label: t('dashboard.certainty'),
        value: percent(stats.average_certainty, 0),
        foot: t('dashboard.certaintyFoot'),
      })),

    el('div', { style: 'height:16px' }),

    el('div', { class: 'grid-2' },
      el('section', { class: 'card' },
        el('div', { class: 'section-head' },
          el('span', { class: 'eyebrow' }, t('dashboard.mix')),
          el('span', { class: 'muted', style: 'font-size:11.5px' },
            t('dashboard.mixTotal', { count: stats.analyses }))),
        verdictComposition({ safe, suspicious: stats.suspicious, blocked: stats.blocked })),

      el('section', { class: 'card' },
        el('div', { class: 'section-head' },
          el('span', { class: 'eyebrow' }, t('dashboard.layers')),
          el('span', { class: 'muted', style: 'font-size:11.5px' }, t('dashboard.layersAll'))),
        layerRanking(stats.by_layer)
          || emptyState(t('dashboard.noAnalyses'), t('dashboard.noAnalysesHint')))),

    el('div', { style: 'height:16px' }),

    el('section', { class: 'card' },
      el('div', { class: 'section-head' },
        el('span', { class: 'eyebrow' }, t('dashboard.activity')),
        el('span', { class: 'muted', style: 'font-size:11.5px' }, t('dashboard.activityHint'))),
      activityStrip(trendTicks(history), WINDOW)),

    el('div', { style: 'height:16px' }),

    el('section', { class: 'card card--flush' },
      el('div', { class: 'card__head' },
        el('span', { class: 'eyebrow' }, t('dashboard.lastRequests')),
        el('span', { class: 'muted', style: 'font-size:11.5px' }, t('dashboard.hashNote'))),
      history.length ? historyTable(history.slice(0, TABLE_ROWS))
        : emptyState(t('dashboard.nothing'), t('dashboard.nothingHint'))),
  ]);

  bindTooltips(root);
}

function trendTicks(history) {
  return [...history].reverse().map((item) => ({
    verdict: item.verdict,
    label: when(item.created_at),
  }));
}

function historyTable(history) {
  const body = el('tbody');
  for (const item of history) {
    body.append(el('tr', {},
      el('td', { class: 'num muted', style: 'white-space:nowrap' }, when(item.created_at)),
      el('td', {}, verdictBadge(item.verdict)),
      el('td', { class: 'num' }, percent(item.certainty, 0)),
      el('td', {}, el('span', { class: 'tag' }, layerLabel(item.detection_layer))),
      el('td', { class: 'muted' }, item.policy_name || item.policy_id || empty()),
      el('td', { class: 'num muted' }, ms(item.latency_ms)),
      el('td', {}, el('code', { class: 'muted', style: 'font-size:11px' }, item.prompt_hash || empty())),
      el('td', { class: 'num muted' },
        item.prompt_length ? t('dashboard.sizeUnit', { count: item.prompt_length }) : empty())));
  }

  return el('div', { class: 'table-wrap' },
    el('table', { class: 'table' },
      el('thead', {},
        el('tr', {},
          el('th', {}, t('dashboard.colTime')),
          el('th', {}, t('dashboard.colVerdict')),
          el('th', {}, t('dashboard.colCertainty')),
          el('th', {}, t('dashboard.colLayer')),
          el('th', {}, t('dashboard.colPolicy')),
          el('th', {}, t('dashboard.colLatency')),
          el('th', {}, t('dashboard.colHash')),
          el('th', {}, t('dashboard.colSize')))),
      body));
}
