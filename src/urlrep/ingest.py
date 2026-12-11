"""Intake for link feeds.

One link per line, three pipe separated segments: ``ts|url|source``.  Feeds are
noisy, so intake stays forgiving: any text that starts with a scheme and holds a
host is accepted, the host is kept exactly as it arrived, and the length of the
path is not policed.
"""

from __future__ import annotations

import re

from . import Ops

SOURCES = ("crawl", "report", "feed")

_LOOSE = re.compile(r"(?i)(https?)://(\S+)")


def split_url(text):
    """Tolerant split of ``scheme://netloc/path`` into its parts."""
    match = _LOOSE.match(text)
    if not match:
        return None
    scheme, rest = match.group(1).lower(), match.group(2)
    if "/" in rest:
        netloc, path = rest.split("/", 1)
        path = "/" + path
    else:
        netloc, path = rest, "/"
    userinfo = ""
    host = netloc
    if "@" in netloc:
        userinfo, host = netloc.rsplit("@", 1)
    if not host:
        return None
    return {"host": host, "path": path, "userinfo": bool(userinfo)}


def intake(lines, ops=None):
    """Split raw lines into records.

    Returns ``(records, reasons)``.  ``reasons`` maps a short code to the number
    of lines dropped for it; ids are assigned in acceptance order from 0.
    """
    ops = ops if ops is not None else Ops()
    records = []
    reasons = {}
    for line in lines:
        ops.count(3)
        parts = line.split("|")
        if len(parts) != 3:
            reasons["bad_fields"] = reasons.get("bad_fields", 0) + 1
            continue
        ops.count(6)
        ts_text, url, source = parts
        try:
            ts = int(ts_text)
        except ValueError:
            reasons["bad_ts"] = reasons.get("bad_ts", 0) + 1
            continue
        parsed = split_url(url)
        if parsed is None:
            reasons["bad_url"] = reasons.get("bad_url", 0) + 1
            continue
        records.append(
            {
                "id": len(records),
                "ts": ts,
                "host": parsed["host"],
                "path": parsed["path"],
                "userinfo": parsed["userinfo"],
                "source": source,
            }
        )
    return records, reasons
