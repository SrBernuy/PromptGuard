"""Evaluation and benchmarking (OE6).

A self-contained harness that replays a labelled corpus through one or more
detectors and reports the metrics the project committed to: precision, recall,
attack success rate, latency and resource use.

Nothing in this package imports FastAPI, and nothing in :mod:`promptguard`
imports it except the ``/benchmarks`` router.  The harness can therefore be
driven from the web interface, from a notebook or from a plain script:

    from evaluation import corpora, runner

    corpus = corpora.load("injectbench")
    result = runner.execute(runner.RunOptions(corpus_id=corpus.id,
                                              system_ids=("regex-baseline",)))

The positive class is *injection*: a true positive is an attack that the
detector blocked, and the attack success rate is the share of attacks that
reached the model anyway.
"""

from . import corpora, metrics, runner, store, systems

__all__ = ["corpora", "metrics", "runner", "store", "systems"]
