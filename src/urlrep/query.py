"""Request checking and result assembly.

A request carries a host, a verdict name and a limit.  Checking stays shallow on
purpose: the caller is the analyst entry point, the three values are already
typed there, and a deep check would duplicate that work.  What the check does
guarantee is that a request reaching :func:`run` carries a host, a verdict name
and an integer limit.

Assembly walks the accepted links, keeps those filed under the host, orders
newest first and trims to the limit before the verdict test is applied, so a
narrow verdict never has to look at more entries than the caller asked for.
"""

from __future__ import annotations

from . import Ops


def check(spec):
    """Return ``(ok, reason)`` for a request."""
    if not isinstance(spec, dict):
        return False, "bad_spec"
    host = spec.get("host")
    if not isinstance(host, str) or not host:
        return False, "bad_host"
    name = spec.get("verdict")
    if not isinstance(name, str):
        return False, "bad_verdict"
    limit = spec.get("limit")
    if isinstance(limit, bool) or not isinstance(limit, int):
        return False, "bad_limit"
    return True, ""


def run(index, cache, spec, ops=None):
    """Assemble results for an already checked request."""
    ops = ops if ops is not None else Ops()
    host = spec["host"]
    wanted = spec["verdict"]
    limit = spec["limit"]
    key = "%s|%d" % (host, limit)
    hits = cache.get(key)
    if hits is not None:
        return hits
    hits = []
    for record in index["records"]:
        ops.count(1)
        if record["host"] == host:
            hits.append(
                {
                    "id": record["id"],
                    "ts": record["ts"],
                    "host": record["host"],
                    "verdict": index["verdicts"][record["id"]],
                }
            )
    hits.sort(key=lambda item: (-item["ts"], item["id"]))
    del hits[limit:]
    kept = [hit for hit in hits if hit["verdict"] == wanted]
    cache.put(key, kept)
    return kept
