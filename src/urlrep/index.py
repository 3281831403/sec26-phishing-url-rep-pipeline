"""Host postings and verdict resolution.

Every accepted link is filed under its host when the index is built, next to the
verdict the analyst should record.  A host lookup therefore touches only that
host's links.

Serialisation writes the whole structure as indented JSON.  It is easy to read
while the field names are still moving, and the build stamp helps when two dumps
have to be compared by hand.
"""

from __future__ import annotations

import json
import time

from . import Ops

MAGIC = "URP4"
BLOCK = ("bad.example", "malware.test", "phish.test")


def verdict(record):
    """Verdict an analyst records for one accepted link."""
    if record["host"] in BLOCK:
        return "malicious"
    return "benign"


def build(records, ops=None):
    """Build the host index; work is counted per record filed."""
    ops = ops if ops is not None else Ops()
    by_host = {}
    verdicts = []
    for record in records:
        ops.count(2)
        verdicts.append(verdict(record))
        by_host.setdefault(record["host"], []).append(record["id"])
    return {
        "records": list(records),
        "verdicts": verdicts,
        "by_host": by_host,
        "hosts": sorted(by_host),
    }


def serialize(index):
    """Write the index out as bytes."""
    payload = {
        "magic": MAGIC,
        "built_at": round(time.time(), 6),
        "records": index["records"],
        "verdicts": index["verdicts"],
        "postings": {name: list(ids) for name, ids in index["by_host"].items()},
    }
    return json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")


def deserialize(data):
    """Rebuild an index from :func:`serialize` output."""
    payload = json.loads(data.decode("utf-8"))
    if payload.get("magic") != MAGIC:
        raise ValueError("unknown index payload")
    records = payload["records"]
    by_host = {}
    for record in records:
        by_host.setdefault(record["host"], []).append(record["id"])
    return {
        "records": records,
        "verdicts": list(payload["verdicts"]),
        "by_host": by_host,
        "hosts": sorted(by_host),
    }
