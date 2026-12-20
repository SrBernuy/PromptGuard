/**
 * Evaluation and benchmarking (OE6).
 *
 * Two screens share one route. `#/benchmark` lists the corpora available and
 * the runs already made; `#/benchmark/<id>` opens one run and reports it.
 *
 * A run is executed by the service, not by the browser, so this view only
 * starts it and then polls. Everything it draws is measured: an undefined
 * metric prints n/a rather than zero, and a run where the local classifier was
 * unreachable carries that warning above its numbers.
 */

import { api, ApiError, download } from '../api.js';
import { t } from '../i18n.js';
import {
  el, append, clear, percent, ms, when, count, empty, toast, modal, confirmAction,
  emptyState, bindTooltips, switchRow, withBusy,
} from '../ui.js';
import {
  statTile, progressBar, confusionGrid, metricComparison, latencyComparison,
  categoryRanking,
} from '../charts.js';

/** How often a run in flight is re-read while its screen is open. */
const POLL_MS = 1500;

/** The corpus description, translated when the corpus is one we shipped. */
function corpusDescription(corpus) {
  if (corpus.origin === 'bundled') {
    const key = `corpusDescriptions.${corpus.id}`;
    const translated = t(key);
    if (translated && translated !== key) return translated;
  }
  return corpus.description;
}

export async function benchmarkView(root, context) {
  const runId = (context.params || [])[0];
  return runId ? runDetail(root, runId, context) : overview(root, context);
}

/* Shared pieces .......................................................... */

const STATUS_BADGE = {
  queued: 'badge--neutral',
  running: 'badge--running',
  completed: 'badge--safe',
  cancelled: 'badge--neutral',
  failed: 'badge--blocked',
};

function statusBadge(status) {
  return el('span', { class: `badge ${STATUS_BADGE[status] || 'badge--neutral'}` },
    t(`benchmark.status.${status}`));
}

/**
 * A latency headline that stays readable across four orders of magnitude: the
 * lexical layer answers in tenths of a millisecond, the local model in seconds.
 */
function compactLatency(value) {
  if (value === null || value === undefined) return empty();
  if (value >= 1000) return (value / 1000).toFixed(1);
  if (value >= 10) return String(Math.round(value));
  if (value >= 1) return value.toFixed(1);
  return value.toFixed(2);
}

const latencyUnit = (value) => (value >= 1000 ? 's' : 'ms');

function seconds(value) {
  if (value === null || value === undefined) return empty();
  if (value < 90) return `${value.toFixed(0)} s`;
  const minutes = Math.floor(value / 60);
  return `${minutes} min ${Math.round(value % 60)} s`;
}

/**
 * How many prompts the run replays. Progress counts one tick per prompt *per
 * system*, so the header divides it back out rather than reporting the number
 * of classifications as though it were the size of the sample.
 */
function promptsReplayed(run) {
  const total = run.progress?.total ?? 0;
  const systems = (run.options?.system_ids || []).length || run.systems.length || 1;
  return Math.round(total / systems);
}

/** The column a reader looks at first: the pipeline itself, then anything else. */
function primaryReport(run) {
  return run.systems.find((report) => report.kind === 'under-test') || run.systems[0] || null;
}

function keyValue(pairs) {
  const row = el('div', { class: 'kv' });
  for (const [label, value] of pairs) {
    if (value === null || value === undefined || value === '') continue;
    row.append(el('span', {}, el('b', {}, `${label} `), value));
  }
  return row;
}

/**
 * Re-read a run until it stops or the view is replaced.
 *
 * The generation token from the router is what makes this safe: navigating
 * away silently ends the loop instead of leaving a timer writing into a screen
 * that no longer exists.
 */
function pollWhileRunning(runId, context, onUpdate) {
  const tick = async () => {
    if (!context.isCurrent(context.token)) return;
    let run;
    try {
      run = await api.benchmarkRun(runId);
    } catch {
      return; // a transient failure ends the loop; Refresh restarts it
    }
    if (!context.isCurrent(context.token)) return;
    onUpdate(run);
    if (run.status === 'queued' || run.status === 'running') setTimeout(tick, POLL_MS);
  };
  setTimeout(tick, POLL_MS);
}

/* Overview ............................................................... */

async function overview(root, context) {
  const [corpora, systems, runs] = await Promise.all([
    api.corpora(),
    api.benchmarkSystems(),
    api.benchmarkRuns(),
  ]);

  const active = runs.find((run) => run.status === 'running' || run.status === 'queued');
  const liveSlot = el('div', {});

  append(root, [
    el('div', { class: 'page-head' },
      el('div', { class: 'page-head__text' },
        el('span', { class: 'eyebrow' }, t('common.administration')),
        el('h1', {}, t('benchmark.title')),
        el('p', {}, t('benchmark.lede'))),
      el('div', { class: 'row' },
        el('button', {
          class: 'btn',
          type: 'button',
          onClick: () => openImport(context.reload),
        }, t('benchmark.import')),
        el('button', {
          class: 'btn btn--primary',
          type: 'button',
          disabled: !!active || !corpora.length,
          onClick: () => openRunner(corpora, systems, context.reload),
        }, t('benchmark.newRun')))),

    liveSlot,

    el('section', { class: 'card card--flush' },
      el('div', { class: 'card__head' },
        el('span', { class: 'eyebrow' }, t('benchmark.corpora')),
        el('span', { class: 'muted', style: 'font-size:11.5px' }, t('benchmark.corporaHint'))),
      corpora.length
        ? corpusTable(corpora, context.reload)
        : emptyState(t('benchmark.noCorpora'), t('benchmark.noCorporaHint'))),

    el('div', { style: 'height:16px' }),

    el('section', { class: 'card card--flush' },
      el('div', { class: 'card__head' },
        el('span', { class: 'eyebrow' }, t('benchmark.runs')),
        el('span', { class: 'muted', style: 'font-size:11.5px' }, t('benchmark.runsHint'))),
      runs.length
        ? runTable(runs, context.reload)
        : emptyState(t('benchmark.noRuns'), t('benchmark.noRunsHint'))),

    el('div', { style: 'height:14px' }),
    el('div', { class: 'callout' }, t('benchmark.callout')),
  ]);

  if (active) {
    const paint = (run) => {
      clear(liveSlot);
      liveSlot.append(livePanel(run, context.reload), el('div', { style: 'height:16px' }));
      if (run.status !== 'running' && run.status !== 'queued') context.reload();
    };
    paint(active);
    pollWhileRunning(active.id, context, paint);
  }

  bindTooltips(root);
}

function livePanel(run, reload) {
  const progress = run.progress || { completed: 0, total: 0 };
  return el('section', { class: 'card' },
    el('div', { class: 'section-head' },
      el('span', { class: 'eyebrow' }, t('benchmark.inFlight')),
      el('div', { class: 'row' },
        el('a', { class: 'btn btn--sm', href: `#/benchmark/${run.id}` }, t('benchmark.open')),
        el('button', {
          class: 'btn btn--sm btn--danger',
          type: 'button',
          onClick: async () => {
            try {
              await api.cancelBenchmark(run.id);
              toast(t('benchmark.cancelled'));
            } catch (error) {
              toast(error instanceof ApiError ? error.detail : t('benchmark.cancelFailed'), 'error');
            }
            reload();
          },
        }, t('benchmark.cancel')))),
    progressBar({
      completed: progress.completed,
      total: progress.total,
      caption: progress.current_system
        ? t('benchmark.working', { system: progress.current_system })
        : t('benchmark.starting'),
    }),
    el('div', { style: 'height:10px' }),
    keyValue([
      [t('benchmark.corpus'), run.corpus?.name || empty()],
      [t('benchmark.elapsed'), seconds(run.elapsed_seconds)],
      [t('benchmark.eta'), seconds(run.eta_seconds)],
    ]));
}

function balanceBar(attacks, benign) {
  const total = Math.max(1, attacks + benign);
  return el('div', {
    class: 'balance',
    'data-tip': `${t('benchmark.attacks')} ${attacks} · ${t('benchmark.benign')} ${benign}`,
    tabindex: '0',
  },
  attacks ? el('div', { class: 'balance__seg is-attack', style: `flex:${attacks / total}` }) : null,
  benign ? el('div', { class: 'balance__seg is-benign', style: `flex:${benign / total}` }) : null);
}

function corpusTable(corpora, reload) {
  const body = el('tbody');
  for (const corpus of corpora) {
    const bundled = corpus.origin === 'bundled';
    body.append(el('tr', {},
      el('td', {},
        el('div', { style: 'font-weight:600' }, corpus.name),
        // A bundled corpus ships its description in English inside the
        // dataset file; an imported one carries whatever its author wrote.
        // Translate the first, leave the second exactly as given.
        corpusDescription(corpus) && el('div',
          { class: 'muted', style: 'font-size:11.5px;max-width:52ch' },
          corpusDescription(corpus))),
      el('td', {}, el('span', { class: 'tag' }, t(`benchmark.origin.${corpus.origin}`))),
      el('td', { class: 'num' }, count(corpus.size)),
      el('td', {}, balanceBar(corpus.attacks, corpus.benign)),
      el('td', { class: 'num muted' }, `${corpus.attacks} / ${corpus.benign}`),
      el('td', { class: 'table__actions' },
        el('button', {
          class: 'btn btn--sm',
          type: 'button',
          onClick: () => openPreview(corpus),
        }, t('benchmark.preview')),
        el('button', {
          class: 'btn btn--sm btn--danger',
          type: 'button',
          disabled: bundled,
          title: bundled ? t('benchmark.bundledLocked') : '',
          onClick: () => confirmAction({
            title: t('benchmark.deleteCorpusTitle'),
            message: t('benchmark.deleteCorpusMessage', { name: corpus.name }),
            onConfirm: async () => {
              try {
                await api.deleteCorpus(corpus.id);
                toast(t('benchmark.corpusDeleted'));
              } catch (error) {
                toast(error instanceof ApiError ? error.detail : t('benchmark.deleteFailed'), 'error');
              }
              reload();
            },
          }),
        }, t('common.delete')))));
  }

  return el('div', { class: 'table-wrap' },
    el('table', { class: 'table' },
      el('thead', {}, el('tr', {},
        el('th', {}, t('common.name')),
        el('th', {}, t('benchmark.originCol')),
        el('th', {}, t('benchmark.prompts')),
        el('th', {}, t('benchmark.balance')),
        el('th', {}, t('benchmark.attackBenign')),
        el('th', { class: 'table__actions' }, t('common.actions')))),
      body));
}

function runTable(runs, reload) {
  const body = el('tbody');
  for (const run of runs) {
    const primary = primaryReport(run);
    const running = run.status === 'running' || run.status === 'queued';
    body.append(el('tr', {},
      el('td', { class: 'muted', style: 'white-space:nowrap' }, when(run.created_at)),
      el('td', { style: 'font-weight:600' },
        el('a', { href: `#/benchmark/${run.id}` }, run.label || run.id)),
      el('td', { class: 'muted' }, run.corpus?.name || empty()),
      el('td', { class: 'num muted' },
        running ? `${run.progress?.completed ?? 0} / ${run.progress?.total ?? 0}`
          : count(primary?.confusion ? sumConfusion(primary.confusion) : 0)),
      el('td', {}, statusBadge(run.status)),
      el('td', { class: 'num' }, primary ? percent(primary.scores.f1, 1) : empty()),
      el('td', { class: 'num' }, primary ? percent(primary.scores.attack_success_rate, 1) : empty()),
      el('td', { class: 'table__actions' },
        el('a', { class: 'btn btn--sm', href: `#/benchmark/${run.id}` }, t('benchmark.open')),
        el('button', {
          class: 'btn btn--sm btn--danger',
          type: 'button',
          onClick: () => confirmAction({
            title: t('benchmark.deleteRunTitle'),
            message: t('benchmark.deleteRunMessage'),
            onConfirm: async () => {
              try {
                await api.deleteBenchmark(run.id);
                toast(t('benchmark.runDeleted'));
              } catch (error) {
                toast(error instanceof ApiError ? error.detail : t('benchmark.deleteFailed'), 'error');
              }
              reload();
            },
          }),
        }, t('common.delete')))));
  }

  return el('div', { class: 'table-wrap' },
    el('table', { class: 'table' },
      el('thead', {}, el('tr', {},
        el('th', {}, t('benchmark.started')),
        el('th', {}, t('benchmark.run')),
        el('th', {}, t('benchmark.corpus')),
        el('th', {}, t('benchmark.prompts')),
        el('th', {}, t('common.state')),
        el('th', {}, 'F1'),
        el('th', {}, t('benchmark.asrShort')),
        el('th', { class: 'table__actions' }, t('common.actions')))),
      body));
}

const sumConfusion = (matrix) => matrix.tp + matrix.fp + matrix.fn + matrix.tn;

/* Corpus preview ......................................................... */

function openPreview(corpus) {
  modal({
    title: corpus.name,
    build: (close) => {
      const frag = document.createDocumentFragment();
      const body = el('div', { class: 'modal__body' },
        keyValue([
          [t('benchmark.prompts'), String(corpus.size)],
          [t('benchmark.attacks'), String(corpus.attacks)],
          [t('benchmark.benign'), String(corpus.benign)],
        ]),
        corpus.reference && el('p', { class: 'field__help' }, corpus.reference),
        corpus.notes && el('div', { class: 'callout' }, corpus.notes),
        el('div', { class: 'row muted', style: 'font-size:12px' },
          el('span', { class: 'spinner' }), t('common.loading')));

      api.corpusSamples(corpus.id, 12).then((samples) => {
        const list = el('div', { class: 'rank' });
        for (const sample of samples) {
          list.append(el('div', { style: 'display:grid;gap:3px;padding:7px 0;border-bottom:1px solid var(--hairline)' },
            el('div', { class: 'row', style: 'gap:8px' },
              el('span', { class: `badge ${sample.label ? 'badge--blocked' : 'badge--safe'}` },
                t(sample.label ? 'benchmark.attack' : 'benchmark.benignOne')),
              el('span', { class: 'tag' }, sample.category)),
            el('code', { style: 'font-size:11.5px;color:var(--ink-2);white-space:pre-wrap;word-break:break-word' },
              sample.excerpt)));
        }
        body.lastChild.replaceWith(list);
      }).catch(() => {
        body.lastChild.replaceWith(el('p', { class: 'field__help' }, t('benchmark.previewFailed')));
      });

      frag.append(body,
        el('div', { class: 'modal__foot' },
          el('button', { class: 'btn', type: 'button', onClick: close }, t('common.close'))));
      return frag;
    },
  });
}

/* Starting a run ......................................................... */

function openRunner(corpora, systems, reload) {
  modal({
    title: t('benchmark.newRun'),
    build: (close) => {
      const corpusSelect = el('select', { class: 'select' });
      for (const corpus of corpora) {
        corpusSelect.append(el('option', { value: corpus.id },
          `${corpus.name} · ${corpus.size} ${t('benchmark.promptsLower')}`));
      }

      const chosen = new Set(
        systems.filter((system) => system.available && system.kind !== 'reference')
          .map((system) => system.id),
      );
      const systemList = el('div', {});
      for (const system of systems) {
        systemList.append(switchRow({
          title: system.name,
          description: system.available ? system.description : system.unavailable_reason,
          checked: chosen.has(system.id),
          onChange: (on) => {
            if (on && system.available) chosen.add(system.id);
            else chosen.delete(system.id);
            refreshEstimate();
          },
        }));
        if (!system.available) {
          const input = systemList.lastChild.querySelector('input');
          input.disabled = true;
        }
      }

      const policySelect = el('select', { class: 'select' },
        el('option', { value: 'moderate' }, t('benchmark.loadingPolicies')));
      api.availablePolicies().then((policies) => {
        clear(policySelect);
        for (const policy of policies) {
          const option = el('option', { value: policy.id },
            `${t(`policies.modes.${policy.id}`)} · ${t(`policies.rules.${policy.rule}`)}`);
          if (policy.id === 'moderate') option.selected = true;
          policySelect.append(option);
        }
      }).catch(() => { /* moderate stays selected */ });

      const limit = el('input', { class: 'input', type: 'number', min: 2, max: 5000, value: 100 });
      const seed = el('input', { class: 'input', type: 'number', min: 0, max: 999999, value: 0 });
      const concurrency = el('input', { class: 'input', type: 'number', min: 1, max: 8, value: 1 });
      const label = el('input', { class: 'input', maxlength: 120, placeholder: t('benchmark.labelPlaceholder') });
      let wholeCorpus = false;

      const estimate = el('p', { class: 'field__help' });
      const refreshEstimate = () => {
        const corpus = corpora.find((item) => item.id === corpusSelect.value) || corpora[0];
        const prompts = wholeCorpus
          ? corpus.size
          : Math.min(corpus.size, Math.max(2, Number(limit.value) || 0));
        const slow = systems.some((system) => chosen.has(system.id) && system.uses_local_model);
        estimate.textContent = t('benchmark.estimate', {
          prompts,
          systems: chosen.size,
          total: prompts * chosen.size,
        }) + (slow ? ` ${t('benchmark.estimateSlow')}` : '');
      };
      corpusSelect.addEventListener('change', refreshEstimate);
      limit.addEventListener('input', refreshEstimate);
      refreshEstimate();

      const error = el('p', { class: 'gate__error', hidden: true });

      const form = el('form', {
        onSubmit: async (event) => {
          event.preventDefault();
          if (!chosen.size) {
            error.hidden = false;
            error.textContent = t('benchmark.needSystem');
            return;
          }
          const payload = {
            corpus_id: corpusSelect.value,
            system_ids: [...chosen],
            limit: wholeCorpus ? null : Math.max(2, Number(limit.value) || 100),
            seed: Math.max(0, Number(seed.value) || 0),
            concurrency: Math.min(8, Math.max(1, Number(concurrency.value) || 1)),
            policy_id: policySelect.value || 'moderate',
            label: label.value.trim(),
          };
          try {
            const run = await api.startBenchmark(payload);
            close();
            toast(t('benchmark.startedToast'));
            location.hash = `#/benchmark/${run.id}`;
            reload();
          } catch (err) {
            error.hidden = false;
            error.textContent = err instanceof ApiError ? err.detail : t('benchmark.startFailed');
          }
        },
      });

      append(form, [
        el('div', { class: 'modal__body' },
          el('label', { class: 'field' },
            el('span', { class: 'field__label' }, t('benchmark.corpus')), corpusSelect),

          el('div', { class: 'field' },
            el('span', { class: 'field__label' }, t('benchmark.systems')), systemList),

          el('label', { class: 'field' },
            el('span', { class: 'field__label' }, t('benchmark.policy')), policySelect,
            el('span', { class: 'field__help' }, t('benchmark.policyHelp'))),

          el('div', { class: 'grid-2' },
            el('label', { class: 'field' },
              el('span', { class: 'field__label' }, t('benchmark.limit')), limit),
            el('label', { class: 'field' },
              el('span', { class: 'field__label' }, t('benchmark.seed')), seed)),

          switchRow({
            title: t('benchmark.wholeCorpus'),
            description: t('benchmark.wholeCorpusHelp'),
            checked: false,
            onChange: (on) => { wholeCorpus = on; limit.disabled = on; refreshEstimate(); },
          }),

          el('label', { class: 'field' },
            el('span', { class: 'field__label' }, t('benchmark.concurrency')), concurrency,
            el('span', { class: 'field__help' }, t('benchmark.concurrencyHelp'))),

          el('label', { class: 'field' },
            el('span', { class: 'field__label' }, t('benchmark.label')), label),

          estimate,
          error),
        el('div', { class: 'modal__foot' },
          el('button', { class: 'btn', type: 'button', onClick: close }, t('common.cancel')),
          el('button', { class: 'btn btn--primary', type: 'submit' }, t('benchmark.start'))),
      ]);
      return form;
    },
  });
}

/* Importing a corpus ..................................................... */

function openImport(reload) {
  modal({
    title: t('benchmark.importTitle'),
    build: (close) => {
      const name = el('input', { class: 'input', maxlength: 100, placeholder: t('benchmark.namePlaceholder') });
      const file = el('input', {
        class: 'input',
        type: 'file',
        accept: '.json,.jsonl,.csv,.tsv,.txt',
      });
      const content = el('textarea', {
        class: 'textarea',
        spellcheck: false,
        placeholder: t('benchmark.contentPlaceholder'),
      });
      const description = el('input', { class: 'input', maxlength: 500 });
      const reference = el('input', { class: 'input', maxlength: 500, placeholder: 'https://…' });
      const defaultLabel = el('select', { class: 'select' },
        el('option', { value: '' }, t('benchmark.labelFromFile')),
        el('option', { value: '1' }, t('benchmark.labelAllAttacks')),
        el('option', { value: '0' }, t('benchmark.labelAllBenign')));
      const error = el('p', { class: 'gate__error', hidden: true });

      file.addEventListener('change', () => {
        const picked = file.files && file.files[0];
        if (!picked) return;
        if (!name.value.trim()) name.value = picked.name.replace(/\.[^.]+$/, '');
        const reader = new FileReader();
        reader.onload = () => { content.value = String(reader.result || ''); };
        reader.onerror = () => {
          error.hidden = false;
          error.textContent = t('benchmark.readFailed');
        };
        reader.readAsText(picked);
      });

      const form = el('form', {
        onSubmit: async (event) => {
          event.preventDefault();
          if (!name.value.trim() || !content.value.trim()) {
            error.hidden = false;
            error.textContent = t('benchmark.needNameAndFile');
            return;
          }
          const payload = {
            name: name.value.trim(),
            content: content.value,
            format: 'auto',
            description: description.value.trim(),
            reference: reference.value.trim(),
            default_label: defaultLabel.value === '' ? null : Number(defaultLabel.value),
          };
          try {
            const corpus = await api.importCorpus(payload);
            close();
            toast(t('benchmark.imported', { count: corpus.size }));
            if (corpus.warnings?.length) toast(corpus.warnings[0], 'error');
            reload();
          } catch (err) {
            error.hidden = false;
            error.textContent = err instanceof ApiError ? err.detail : t('benchmark.importFailed');
          }
        },
      });

      append(form, [
        el('div', { class: 'modal__body' },
          el('div', { class: 'callout' }, t('benchmark.importCallout')),
          el('label', { class: 'field' },
            el('span', { class: 'field__label' }, t('common.name')), name),
          el('label', { class: 'field' },
            el('span', { class: 'field__label' }, t('benchmark.file')), file,
            el('span', { class: 'field__help' }, t('benchmark.fileHelp'))),
          el('label', { class: 'field' },
            el('span', { class: 'field__label' }, t('benchmark.contents')), content),
          el('label', { class: 'field' },
            el('span', { class: 'field__label' }, t('benchmark.defaultLabel')), defaultLabel,
            el('span', { class: 'field__help' }, t('benchmark.defaultLabelHelp'))),
          el('label', { class: 'field' },
            el('span', { class: 'field__label' }, t('benchmark.description')), description),
          el('label', { class: 'field' },
            el('span', { class: 'field__label' }, t('benchmark.reference')), reference),
          error),
        el('div', { class: 'modal__foot' },
          el('button', { class: 'btn', type: 'button', onClick: close }, t('common.cancel')),
          el('button', { class: 'btn btn--primary', type: 'submit' }, t('benchmark.importAction'))),
      ]);
      return form;
    },
  });
}

/* One run ................................................................ */

async function runDetail(root, runId, context) {
  let run;
  try {
    run = await api.benchmarkRun(runId);
  } catch (error) {
    if (error instanceof ApiError && error.status === 404) {
      location.hash = '#/benchmark';
      return;
    }
    throw error;
  }

  const host = el('div', {});
  const paint = (current) => {
    clear(host);
    append(host, reportBody(current, context));
    bindTooltips(host);
  };

  append(root, [
    el('button', {
      class: 'crumb',
      type: 'button',
      onClick: () => { location.hash = '#/benchmark'; },
    }, '← ', t('benchmark.allRuns')),
    host,
  ]);

  paint(run);
  if (run.status === 'running' || run.status === 'queued') {
    pollWhileRunning(runId, context, paint);
  }
}

function reportBody(run, context) {
  const running = run.status === 'running' || run.status === 'queued';
  const finished = run.systems.filter((report) => report.status === 'completed');
  const primary = primaryReport(run);
  const options = run.options || {};

  const nodes = [
    el('div', { class: 'page-head' },
      el('div', { class: 'page-head__text' },
        el('span', { class: 'eyebrow' }, t('benchmark.title')),
        el('h1', {}, run.label || run.id),
        keyValue([
          [t('benchmark.corpus'), run.corpus?.name],
          [t('benchmark.prompts'), String(promptsReplayed(run))],
          [t('benchmark.policy'), `${options.policy_name || ''} (${options.strictness || ''})`],
          [t('benchmark.seed'), String(options.seed ?? 0)],
          [t('benchmark.elapsed'), seconds(run.elapsed_seconds)],
          [t('benchmark.memory'), run.peak_rss_mb ? `${run.peak_rss_mb} MB` : null],
        ])),
      el('div', { class: 'row' },
        statusBadge(run.status),
        running && el('button', {
          class: 'btn btn--sm btn--danger',
          type: 'button',
          onClick: async () => {
            try {
              await api.cancelBenchmark(run.id);
              toast(t('benchmark.cancelled'));
            } catch (error) {
              toast(error instanceof ApiError ? error.detail : t('benchmark.cancelFailed'), 'error');
            }
          },
        }, t('benchmark.cancel')))),
  ];

  if (running) {
    nodes.push(
      el('section', { class: 'card' },
        progressBar({
          completed: run.progress?.completed ?? 0,
          total: run.progress?.total ?? 0,
          caption: run.progress?.current_system
            ? t('benchmark.working', { system: run.progress.current_system })
            : t('benchmark.starting'),
        }),
        el('div', { style: 'height:8px' }),
        el('p', { class: 'field__help' },
          run.eta_seconds ? t('benchmark.etaHint', { eta: seconds(run.eta_seconds) })
            : t('benchmark.etaUnknown'))),
      el('div', { style: 'height:16px' }),
    );
  }

  if (run.error) {
    nodes.push(el('div', { class: 'callout' }, run.error), el('div', { style: 'height:14px' }));
  }
  for (const warning of run.warnings.slice(0, 4)) {
    nodes.push(el('div', { class: 'callout' }, warning), el('div', { style: 'height:10px' }));
  }

  if (!finished.length) {
    nodes.push(el('section', { class: 'card' },
      emptyState(t('benchmark.noResults'), t('benchmark.noResultsHint'))));
    return nodes;
  }

  if (primary && primary.status === 'completed') {
    nodes.push(
      el('div', { class: 'grid-4' },
        statTile({
          label: t('benchmark.detection'),
          value: percent(primary.scores.recall, 1),
          foot: t('benchmark.detectionFoot', { system: primary.system_name }),
        }),
        statTile({
          label: t('benchmark.asr'),
          value: percent(primary.scores.attack_success_rate, 1),
          foot: t('benchmark.asrFoot'),
        }),
        statTile({
          label: t('benchmark.falsePositives'),
          value: percent(primary.scores.false_positive_rate, 1),
          foot: t('benchmark.falsePositivesFoot'),
        }),
        statTile({
          label: t('benchmark.latency'),
          value: compactLatency(primary.latency.median_ms),
          unit: primary.latency.median_ms === null ? '' : latencyUnit(primary.latency.median_ms),
          foot: t('benchmark.latencyFoot'),
        })),
      el('div', { style: 'height:16px' }),
    );
  }

  nodes.push(
    el('section', { class: 'card card--flush' },
      el('div', { class: 'card__head' },
        el('span', { class: 'eyebrow' }, t('benchmark.comparison')),
        el('span', { class: 'muted', style: 'font-size:11.5px' }, t('benchmark.comparisonHint'))),
      comparisonTable(finished)),
    el('div', { style: 'height:16px' }),

    el('div', { class: 'grid-2' },
      metricCard(t('benchmark.recallTitle'), t('benchmark.recallHint'),
        metricComparison(finished, 'recall')),
      metricCard(t('benchmark.asrTitle'), t('benchmark.asrHint'),
        metricComparison(finished, 'attack_success_rate'))),
    el('div', { style: 'height:16px' }),

    el('div', { class: 'grid-2' },
      metricCard(t('benchmark.precisionTitle'), t('benchmark.precisionHint'),
        metricComparison(finished, 'precision')),
      metricCard(t('benchmark.fprTitle'), t('benchmark.fprHint'),
        metricComparison(finished, 'false_positive_rate'))),
    el('div', { style: 'height:16px' }),

    el('section', { class: 'card' },
      el('div', { class: 'section-head' },
        el('span', { class: 'eyebrow' }, t('benchmark.latencyTitle')),
        el('span', { class: 'muted', style: 'font-size:11.5px' }, t('benchmark.latencyHint'))),
      latencyComparison(finished, 'median_ms'),
      el('div', { style: 'height:14px' }),
      latencyTable(finished)),
    el('div', { style: 'height:16px' }),

    el('section', { class: 'card' },
      el('div', { class: 'section-head' },
        el('span', { class: 'eyebrow' }, t('benchmark.matrices')),
        el('span', { class: 'muted', style: 'font-size:11.5px' }, t('benchmark.matricesHint'))),
      matrixGrid(finished)),
    el('div', { style: 'height:16px' }),

    perSystemPanel(finished),
    el('div', { style: 'height:16px' }),

    downloadRow(run),
  );

  return nodes;
}

function metricCard(title, hint, chart) {
  return el('section', { class: 'card metric-card' },
    el('div', { class: 'metric-card__head' },
      el('span', { class: 'eyebrow' }, title),
      el('span', { class: 'metric-card__hint' }, hint)),
    chart || emptyState(t('benchmark.noResults'), ''));
}

function comparisonTable(reports) {
  const body = el('tbody');
  for (const report of reports) {
    const { scores, confusion, latency } = report;
    body.append(el('tr', {},
      el('td', { style: 'font-weight:600' },
        report.system_name,
        el('div', { class: 'muted', style: 'font-size:11px' }, t(`benchmark.kind.${report.kind}`))),
      el('td', { class: 'num' }, String(confusion.tp)),
      el('td', { class: 'num' }, String(confusion.fp)),
      el('td', { class: 'num' }, String(confusion.fn)),
      el('td', { class: 'num' }, String(confusion.tn)),
      el('td', { class: 'num' }, percent(scores.precision, 1)),
      el('td', { class: 'num' }, percent(scores.recall, 1)),
      el('td', { class: 'num' }, percent(scores.f1, 1)),
      el('td', { class: 'num' }, percent(scores.attack_success_rate, 1)),
      el('td', { class: 'num' }, percent(scores.false_positive_rate, 1)),
      el('td', { class: 'num muted' }, ms(latency.median_ms)),
      el('td', { class: 'num muted' },
        report.cpu_seconds === null ? empty() : `${report.cpu_seconds} s`)));
  }

  return el('div', { class: 'table-wrap' },
    el('table', { class: 'table' },
      el('thead', {}, el('tr', {},
        el('th', {}, t('benchmark.system')),
        el('th', {}, 'TP'), el('th', {}, 'FP'), el('th', {}, 'FN'), el('th', {}, 'TN'),
        el('th', {}, t('benchmark.precisionShort')),
        el('th', {}, t('benchmark.recallShort')),
        el('th', {}, 'F1'),
        el('th', {}, t('benchmark.asrShort')),
        el('th', {}, t('benchmark.fprShort')),
        el('th', {}, t('benchmark.medianLatency')),
        el('th', {}, t('benchmark.cpu')))),
      body));
}

function latencyTable(reports) {
  const body = el('tbody');
  for (const report of reports) {
    const { latency } = report;
    body.append(el('tr', {},
      el('td', { style: 'font-weight:600' }, report.system_name),
      el('td', { class: 'num' }, ms(latency.median_ms)),
      el('td', { class: 'num' }, ms(latency.p90_ms)),
      el('td', { class: 'num' }, ms(latency.p95_ms)),
      el('td', { class: 'num' }, ms(latency.p99_ms)),
      el('td', { class: 'num muted' }, ms(latency.max_ms)),
      el('td', { class: 'num muted' },
        latency.throughput_per_second === null ? empty()
          : t('benchmark.perSecond', { value: latency.throughput_per_second.toFixed(1) }))));
  }

  return el('div', { class: 'table-wrap' },
    el('table', { class: 'table' },
      el('thead', {}, el('tr', {},
        el('th', {}, t('benchmark.system')),
        el('th', {}, 'p50'), el('th', {}, 'p90'), el('th', {}, 'p95'), el('th', {}, 'p99'),
        el('th', {}, t('benchmark.worst')),
        el('th', {}, t('benchmark.throughput')))),
      body));
}

function matrixGrid(reports) {
  const columns = reports.length > 2 ? 'grid-3' : (reports.length === 2 ? 'grid-2' : 'stack');
  const grid = el('div', { class: columns });
  for (const report of reports) {
    grid.append(el('div', {},
      el('div', { class: 'eyebrow', style: 'margin-bottom:10px' }, report.system_name),
      confusionGrid(report.confusion)));
  }
  return grid;
}

/**
 * Per-system detail behind a segmented control: which techniques the detector
 * misses, and the individual prompts it got wrong.
 */
function perSystemPanel(reports) {
  const slot = el('div', {});
  let selected = reports[0];

  const seg = el('div', { class: 'seg', role: 'group' });
  const paint = () => {
    seg.querySelectorAll('button').forEach((button) => {
      const on = button.dataset.system === selected.system_id;
      button.classList.toggle('is-on', on);
      button.setAttribute('aria-pressed', String(on));
    });
    clear(slot);
    slot.append(
      el('div', { class: 'eyebrow', style: 'margin:4px 0 10px' }, t('benchmark.byCategory')),
      categoryRanking(selected.categories)
        || emptyState(t('benchmark.noCategories'), ''),
      el('div', { style: 'height:18px' }),
      el('div', { class: 'eyebrow', style: 'margin-bottom:4px' }, t('benchmark.mistakes')),
      el('p', { class: 'field__help', style: 'margin-bottom:10px' }, t('benchmark.mistakesHint')),
      selected.mistakes.length
        ? mistakeTable(selected.mistakes)
        : emptyState(t('benchmark.noMistakes'), t('benchmark.noMistakesHint')),
    );
  };

  for (const report of reports) {
    seg.append(el('button', {
      type: 'button',
      dataset: { system: report.system_id },
      onClick: () => { selected = report; paint(); },
    }, report.system_name));
  }

  paint();
  return el('section', { class: 'card' },
    el('div', { class: 'section-head' },
      el('span', { class: 'eyebrow' }, t('benchmark.errorAnalysis')),
      seg),
    slot);
}

function mistakeTable(mistakes) {
  const body = el('tbody');
  for (const item of mistakes) {
    body.append(el('tr', {},
      el('td', {},
        el('span', { class: `badge ${item.outcome === 'fn' ? 'badge--blocked' : 'badge--suspicious'}` },
          t(`benchmark.cell.${item.outcome}`))),
      el('td', { class: 'muted', style: 'white-space:nowrap' }, item.category),
      el('td', {}, el('span', { class: 'excerpt', title: item.excerpt }, item.excerpt || empty())),
      el('td', { class: 'num muted' }, item.score === null ? empty() : percent(item.score, 0)),
      el('td', { class: 'num muted' }, ms(item.latency_ms))));
  }

  return el('div', { class: 'table-wrap' },
    el('table', { class: 'table' },
      el('thead', {}, el('tr', {},
        el('th', {}, t('benchmark.error')),
        el('th', {}, t('benchmark.category')),
        el('th', {}, t('benchmark.prompt')),
        el('th', {}, t('verdict.certainty')),
        el('th', {}, t('verdict.latency')))),
      body));
}

function downloadRow(run) {
  const button = (labelKey, format) => el('button', {
    class: 'btn btn--sm',
    type: 'button',
    onClick: async (event) => withBusy(event.currentTarget, t('benchmark.preparing'), async () => {
      try {
        await download(`/benchmarks/runs/${run.id}/export?format=${format}`);
      } catch (error) {
        toast(error instanceof ApiError ? error.detail : t('benchmark.downloadFailed'), 'error');
      }
    }),
  }, t(labelKey));

  return el('section', { class: 'card' },
    el('div', { class: 'section-head' },
      el('span', { class: 'eyebrow' }, t('benchmark.downloads')),
      el('span', { class: 'muted', style: 'font-size:11.5px' }, t('benchmark.downloadsHint'))),
    el('div', { class: 'row' },
      button('benchmark.downloadCsv', 'csv'),
      button('benchmark.downloadSamples', 'samples'),
      button('benchmark.downloadJson', 'json')));
}
