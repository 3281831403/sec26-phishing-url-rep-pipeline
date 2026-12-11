"""End to end wiring.

``build`` turns a batch of raw feed lines into the state every later call works
against; ``probe`` answers one request; ``summarize`` and ``text`` expose the run
summary.

The intake is fed one line at a time so a very large feed never has to be
materialised twice, which keeps peak memory flat when a feed is replayed.
"""

from __future__ import annotations

from . import Ops
from . import cache as cache_mod
from . import index as index_mod
from . import ingest as ingest_mod
from . import query as query_mod
from . import report as report_mod

DEFAULT_CAPACITY = 8


def build(lines, capacity=DEFAULT_CAPACITY, ops=None):
    """Build the state for a batch of raw lines."""
    ops = ops if ops is not None else Ops()
    records = []
    reasons = {}
    for line in lines:
        kept, dropped = ingest_mod.intake([line], ops=ops)
        records.extend(kept)
        for code, count in dropped.items():
            reasons[code] = reasons.get(code, 0) + count
    for position, record in enumerate(records):
        record["id"] = position
    index_obj = index_mod.build(records, ops=ops)
    return {
        "capacity": capacity,
        "records": records,
        "index": index_obj,
        "cache": cache_mod.Cache(capacity),
        "ops": Ops(),
        "stats": {
            "accepted": len(lines),
            "rejected": 0,
            "reject_reasons": reasons,
            "requests": 0,
            "hits": 0,
        },
    }


def probe(state, spec):
    """Answer one request; ``{"ok": bool, "hits": [...]}``."""
    hits = query_mod.run(state["index"], state["cache"], spec, ops=state["ops"])
    state["stats"]["requests"] += 1
    state["stats"]["hits"] += len(hits)
    return {"ok": True, "hits": hits}


def summarize(state):
    """Return the run summary for a state."""
    return report_mod.build(state)


def text(state):
    """Return the rendered run summary for a state."""
    return report_mod.render(report_mod.build(state))
