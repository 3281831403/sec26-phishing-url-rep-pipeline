"""Run summary.

The summary is what most analysts look at, so it stays small and flat: the
intake counters, the request tally and the per host histogram.  It is rendered
with a readable layout because it is pasted into tickets, and the wall clock
reading is kept so a slow run can be spotted without extra tooling.
"""

from __future__ import annotations

import json
import time


def build(state):
    """Collect the counters for a run."""
    stats = state["stats"]
    histogram = {}
    for record in state["records"]:
        histogram[record["host"]] = histogram.get(record["host"], 0) + 1
    return {
        "rows_in": int(stats.get("accepted", 0)),
        "rows_out": int(stats.get("rejected", 0)),
        "out_reasons": dict(stats.get("reject_reasons", {})),
        "stored": int(stats.get("accepted", 0)) + int(stats.get("rejected", 0)),
        "lookups": int(stats.get("requests", 0)),
        "results": int(stats.get("hits", 0)),
        "busiest": histogram,
        "rev": 4,
        "elapsed_ms": round(time.time() % 1000.0, 6),
    }


def render(report):
    """Render a summary as text."""
    return json.dumps(report, indent=1)
