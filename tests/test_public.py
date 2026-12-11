"""Public checks for the URL reputation triage pipeline.

The batch is generated here, so a failure is reproducible.  Nothing here
measures a budget; these checks pin the contract the counted targets rest on:
what a batch reports about itself, what a hit looks like, which URL shapes count
as suspicious, that a malformed line never reaches the payload list, and that
the run summary carries every fixed entry.
"""

from __future__ import annotations

import json
import random

from urlrep import pipeline

BLOCKED = ("bad.example", "malware.test", "phish.test")
PLAIN = ("shop.example", "cdn.example", "news.example", "bank.example")
SOURCES = ("crawl", "report", "feed")
VERDICTS = ("benign", "suspicious", "malicious")

EXPECTED_FIELDS = {
    "rows_in", "rows_out", "out_reasons", "stored", "host_count",
    "lookups", "results", "cache_hit", "cache_miss", "top_hosts", "rev",
}

STAMP_MIN = 1600000000
STAMP_MAX = 1900000000


def make_lines(seed, n):
    rng = random.Random(seed)
    stamp = 1700000000
    lines = []
    for _ in range(n):
        stamp += rng.randint(9, 37)
        roll = rng.random()
        if roll < 0.20:
            host = rng.choice(BLOCKED)
            url = "http://%s/login" % host
        elif roll < 0.35:
            host = rng.choice(("192.0.2.10", "192.0.2.11"))
            url = "http://%s/session" % host
        elif roll < 0.45:
            host = "xn--bcher-kva.example"
            url = "http://%s/account" % host
        elif roll < 0.60:
            host = rng.choice(PLAIN)
            url = "http://user:pw@%s/login" % host
        elif roll < 0.75:
            host = rng.choice(PLAIN)
            url = "http://%s/download%s" % (host, rng.choice((".exe", ".zip", ".scr", ".apk")))
        else:
            host = rng.choice(PLAIN)
            url = "https://%s/%s" % (host, rng.choice(("page", "index", "about")))
        source = rng.choices(SOURCES, weights=(0.6, 0.3, 0.1))[0]
        if rng.random() < 0.12:
            url = url.replace(host, host.upper())
        if rng.random() < 0.10:
            source = source.upper()
        lines.append("%d|%s|%s" % (stamp, url, source))
    return lines


def bad_lines():
    """Ten malformed lines, one or more per refusal reason."""
    return [
        "no pipes at all",
        "1700000000|https://shop.example/x",
        "1700000000|https://shop.example/x|crawl|extra",
        "170000000|https://shop.example/x|crawl",
        "1550000000|https://shop.example/x|crawl",
        "ftp://shop.example/x",
        "1700000000|https://shop.example/x|mail",
        "1700000000|https://shop.example:8080/x|crawl",
        "1700000000|https://shop..example/x|crawl",
        "1700000000|https://shop.example/x y|crawl",
    ]


def malformed_7():
    """Seven malformed lines, one per refusal reason."""
    return [
        "broken",
        "1550000000|https://shop.example/x|crawl",
        "1700000000|ftp://shop.example/x|crawl",
        "1700000000|https://shop.example:8080/x|crawl",
        "1700000000|https://shop..example/x|crawl",
        "1700000000|https://shop.example/x|mail",
        "1700000000|https://shop.example/x|",
    ]


def split_url(text):
    import re

    pattern = re.compile(r"(https?)://([^/?#\s]+)(/[^?#\s]*)?\Z")
    match = pattern.match(text)
    if not match:
        return None
    netloc, path = match.group(2), match.group(3) or "/"
    userinfo = ""
    host = netloc
    if "@" in netloc:
        userinfo, host = netloc.rsplit("@", 1)
        if not userinfo:
            return None
    if ":" in host:
        return None
    host = host.lower()
    if not host or len(host) > 253:
        return None
    return {"host": host, "path": path, "userinfo": bool(userinfo)}


def verdict(host, path, userinfo):
    if host in BLOCKED:
        return "malicious"
    if userinfo or host.count(".") == 3 or "xn--" in host:
        return "suspicious"
    if path.endswith((".exe", ".zip", ".scr", ".apk")):
        return "suspicious"
    return "benign"


def reference(lines):
    """Independent reading of a batch, used as ground truth."""
    import re

    whole = re.compile(r"-?[0-9]+\Z")
    domain = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+\Z")
    records = []
    for line in lines:
        parts = line.split("|")
        if len(parts) != 3:
            continue
        ts_text, url, source = parts
        if not whole.match(ts_text):
            continue
        ts = int(ts_text)
        if not STAMP_MIN <= ts <= STAMP_MAX:
            continue
        parsed = split_url(url)
        if parsed is None:
            continue
        host = parsed["host"]
        if host.count(".") == 3:
            if any(int(part) > 255 for part in host.split(".")):
                continue
        elif not domain.match(host):
            continue
        source = source.strip().lower()
        if source not in SOURCES:
            continue
        records.append({"id": len(records), "ts": ts, "host": host,
                        "path": parsed["path"], "userinfo": parsed["userinfo"],
                        "source": source})
    return records


def reference_hits(records, spec):
    wanted = [record for record in records
              if record["host"] == spec["host"]
              and verdict(record["host"], record["path"], record["userinfo"]) == spec["verdict"]]
    wanted.sort(key=lambda record: (-record["ts"], record["id"]))
    return [{"id": record["id"], "ts": record["ts"], "host": record["host"],
             "verdict": spec["verdict"]} for record in wanted[: spec["limit"]]]


def busiest_host(records):
    counts = {}
    for record in records:
        counts[record["host"]] = counts.get(record["host"], 0) + 1
    return max(sorted(counts), key=lambda name: counts[name])


def test_batch_counts_clean_and_malformed():
    lines = make_lines(11, 46) + bad_lines()
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert report["rows_in"] == 46
    assert report["rows_out"] == 10
    assert report["stored"] == 46
    assert sum(report["out_reasons"].values()) == 10


def test_hit_shape_and_order():
    lines = make_lines(12, 220)
    records = reference(lines)
    state = pipeline.build(lines)
    host = busiest_host(records)
    spec = {"host": host, "verdict": "suspicious", "limit": 5}
    answer = pipeline.probe(state, spec)
    assert answer["ok"] is True
    hits = answer["hits"]
    assert isinstance(hits, list)
    for hit in hits:
        assert set(hit) == {"id", "ts", "host", "verdict"}
        assert isinstance(hit["id"], int) and not isinstance(hit["id"], bool)
        assert hit["host"] == host
        assert hit["verdict"] == "suspicious"
    assert hits == reference_hits(records, spec)


def test_url_shapes():
    lines = ["1700000000|https://shop.example/page|crawl",
             "1700000001|http://bad.example/login|report",
             "1700000002|http://192.0.2.10/session|feed",
             "1700000003|http://xn--bcher-kva.example/account|crawl",
             "1700000004|http://user:pw@shop.example/login|report",
             "1700000005|http://cdn.example/file.zip|feed"]
    records = reference(lines)
    state = pipeline.build(lines)
    for host in ("shop.example", "bad.example", "192.0.2.10", "xn--bcher-kva.example", "cdn.example"):
        for name in VERDICTS:
            spec = {"host": host, "verdict": name, "limit": 10}
            assert pipeline.probe(state, spec)["hits"] == reference_hits(records, spec), (host, name)


def test_malformed_lines_do_not_reach_payload():
    good = make_lines(14, 24)
    lines = good[:12] + malformed_7() + good[12:]
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert report["rows_in"] == 24
    assert report["rows_out"] == 7
    assert report["stored"] == 24
    assert sum(report["out_reasons"].values()) == 7


def test_summary_schema_complete():
    lines = make_lines(15, 60)
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert set(report) == EXPECTED_FIELDS
    assert report["rev"] == "4"
    assert report["rows_in"] == 60
    assert isinstance(report["top_hosts"], list)
    assert len(report["top_hosts"]) <= 3
    rendered = pipeline.text(state)
    assert json.loads(rendered)["rows_in"] == 60
