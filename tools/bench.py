"""Print the current value of every counted target next to its threshold.

Run from the repository root::

    python tools/bench.py

The batch is generated here, so the numbers move only when the implementation
moves.  Every line is one target: current value, comparison, threshold, verdict.
"""

from __future__ import annotations

import gc
import random
import re
import sys
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from urlrep import Ops, cache, index, pipeline, query  # noqa: E402

BLOCKED = ("bad.example", "malware.test", "phish.test")
PLAIN = ("shop.example", "cdn.example", "news.example", "bank.example")
SOURCES = ("crawl", "report", "feed")
VERDICTS = ("benign", "suspicious", "malicious")

CORPUS = 400
BATCH_BAD = 20
QUERIES = 40
CAPACITY = 8

LARGE_CORPUS = 4000
LARGE_BAD = 200
LARGE_QUERIES = 400

ACC_MIN = 0.95
PROBE_MAX = 95
PROBE_ONE_MAX = 14
WARM_MAX = 0.05
BYTES_MAX = 8445
INTAKE_MAX = 1218
LARGE_PROBE_MAX = 746
LARGE_MEMORY_MAX = 2796175
ACCEPTED_EXPECT = CORPUS - BATCH_BAD

STAMP_MIN = 1600000000
STAMP_MAX = 1900000000
_INT = re.compile(r"-?[0-9]+\Z")
_DOMAIN = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+\Z")
_URL = re.compile(r"(https?)://([^/?#\s]+)(/[^?#\s]*)?\Z")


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


def split_url(text):
    match = _URL.match(text)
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
    records = []
    for line in lines:
        parts = line.split("|")
        if len(parts) != 3:
            continue
        ts_text, url, source = parts
        if not _INT.match(ts_text):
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
        elif not _DOMAIN.match(host):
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


def make_specs(seed, n, limit=5):
    rng = random.Random(seed)
    hosts = BLOCKED + PLAIN + ("192.0.2.10", "192.0.2.11", "xn--bcher-kva.example")
    return [{"host": rng.choice(hosts),
             "verdict": rng.choice(VERDICTS),
             "limit": limit} for _ in range(n)]


def f1(got, want):
    got_ids = {hit["id"] for hit in got}
    want_ids = {hit["id"] for hit in want}
    if not want_ids:
        return 1.0 if not got_ids else 0.0
    if not got_ids:
        return 0.0
    common = len(got_ids & want_ids)
    if not common:
        return 0.0
    precision = common / len(got_ids)
    recall = common / len(want_ids)
    return 2 * precision * recall / (precision + recall)


def batch_with_rejects(seed, total, bad):
    good = make_lines(seed, total - bad)
    half = len(good) // 2
    noisy = bad_lines() * (bad // len(bad_lines()))
    return good[:half] + noisy + good[half:]


def rows():
    out = []
    random.seed(20261119)
    lines = batch_with_rejects(21, CORPUS, BATCH_BAD)
    reference_records = reference(lines)

    intake = Ops()
    state = pipeline.build(lines, capacity=CAPACITY, ops=intake)
    out.append(("ingest+build ops", intake.ops, "<=", INTAKE_MAX))

    report = pipeline.summarize(state)
    out.append(("accepted count", report["rows_in"], "==", ACCEPTED_EXPECT))

    data = index.serialize(state["index"])
    out.append(("serialized bytes", len(data), "<=", BYTES_MAX))

    specs = make_specs(31, QUERIES)
    scores = [f1(pipeline.probe(state, spec)["hits"], reference_hits(reference_records, spec))
              for spec in specs]
    out.append(("mean f1", round(sum(scores) / len(scores), 4), ">=", ACC_MIN))

    state2 = pipeline.build(lines, capacity=CAPACITY)
    for spec in specs:
        pipeline.probe(state2, spec)
    out.append(("probe ops (40)", state2["ops"].ops, "<=", PROBE_MAX))

    state3 = pipeline.build(lines, capacity=CAPACITY)
    for spec in make_specs(32, QUERIES, limit=1):
        pipeline.probe(state3, spec)
    out.append(("probe ops (limit 1)", state3["ops"].ops, "<=", PROBE_ONE_MAX))

    large_lines = batch_with_rejects(71, LARGE_CORPUS, LARGE_BAD)
    large_reference = reference(large_lines)
    large_state = pipeline.build(large_lines, capacity=CAPACITY)
    large_specs = make_specs(201, LARGE_QUERIES)
    large_scores = [f1(pipeline.probe(large_state, spec)["hits"],
                       reference_hits(large_reference, spec)) for spec in large_specs]
    out.append(("10x mean f1", round(sum(large_scores) / len(large_scores), 4), ">=", ACC_MIN))
    out.append(("10x probe ops", large_state["ops"].ops, "<=", LARGE_PROBE_MAX))

    memory_lines = batch_with_rejects(72, LARGE_CORPUS, LARGE_BAD)
    memory_specs = make_specs(202, LARGE_QUERIES)
    gc.collect()
    tracemalloc.start()
    memory_state = pipeline.build(memory_lines, capacity=CAPACITY)
    for spec in memory_specs[:100]:
        pipeline.probe(memory_state, spec)
    payload = index.serialize(memory_state["index"])
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    out.append(("10x peak memory", peak, "<=", LARGE_MEMORY_MAX))

    state4 = pipeline.build(lines, capacity=CAPACITY)
    warm_specs = [{"host": (BLOCKED + PLAIN)[position % 7],
                   "verdict": VERDICTS[position % len(VERDICTS)],
                   "limit": 5} for position in range(8)]
    before = state4["ops"].ops
    first = [pipeline.probe(state4, spec)["hits"] for spec in warm_specs]
    first_cost = state4["ops"].ops - before
    before = state4["ops"].ops
    second = [pipeline.probe(state4, spec)["hits"] for spec in warm_specs]
    second_cost = state4["ops"].ops - before
    ratio = 1.0 if not first_cost else second_cost / first_cost
    out.append(("warm/cold ops ratio", round(ratio, 3), "<=", WARM_MAX))
    out.append(("warm answers wrong",
                sum(1 for spec, hits in zip(warm_specs, second)
                    if f1(hits, reference_hits(reference_records, spec)) < 1.0), "==", 0))

    cold = pipeline.build(lines, capacity=CAPACITY)
    mismatches = 0
    for spec in specs[:12]:
        want = reference_hits(reference_records, spec)
        first_hits = pipeline.probe(cold, spec)["hits"]
        second_hits = pipeline.probe(cold, spec)["hits"]
        if first_hits != second_hits or f1(first_hits, want) < 1.0:
            mismatches += 1
    out.append(("consistency mismatches", mismatches, "==", 0))

    malformed_state = pipeline.build(bad_lines())
    bad_report = pipeline.summarize(malformed_state)
    out.append(("malformed rejected", bad_report["rows_out"], "==", 10))

    probe = pipeline.build(make_lines(22, 80), capacity=CAPACITY)
    snapshot = (pipeline.text(probe), index.serialize(probe["index"]))
    leaked = 0
    for spec in (
        {"host": "SHOP.EXAMPLE", "verdict": "benign", "limit": 5},
        {"host": "shop.example", "verdict": "trusted", "limit": 5},
        {"host": "shop.example", "verdict": "benign", "limit": 0},
        {"host": "shop.example", "verdict": "benign", "limit": 51},
        {"host": "shop.example", "verdict": "benign", "limit": True},
        {"host": "", "verdict": "benign", "limit": 5},
        {"host": 7, "verdict": "benign", "limit": 5},
        {"host": "shop.example", "limit": 5},
        {"host": "shop.example", "verdict": "benign"},
        {"host": "shop.example", "verdict": "benign", "limit": 5, "extra": 1},
        "not a request",
    ):
        try:
            answer = pipeline.probe(probe, spec)
            if answer.get("ok"):
                leaked += 1
        except Exception:
            leaked += 1
    if (pipeline.text(probe), index.serialize(probe["index"])) != snapshot:
        leaked += 1
    out.append(("bad requests accepted", leaked, "==", 0))

    one = pipeline.build(make_lines(23, CORPUS), capacity=CAPACITY)
    two = pipeline.build(make_lines(23, CORPUS), capacity=CAPACITY)
    out.append(("identical bytes", 1 if index.serialize(one["index"]) == index.serialize(two["index"]) else 0, "==", 1))
    out.append(("identical summary", 1 if pipeline.text(one) == pipeline.text(two) else 0, "==", 1))
    return out


def main():
    print("%-24s %14s %5s %-10s %s" % ("target", "value", "", "threshold", "verdict"))
    failures = 0
    try:
        measured = rows()
    except Exception as exc:  # pragma: no cover - the initial build can raise
        print("measurement failed: %r" % (exc,))
        return 1
    for name, value, op, limit in measured:
        if op == "<=":
            ok = value <= limit
        elif op == ">=":
            ok = value >= limit
        else:
            ok = value == limit
        failures += 0 if ok else 1
        print("%-24s %14s %5s %-10s %s" % (name, value, "", op + " " + str(limit), "PASS" if ok else "FAIL"))
    print("\n%d/%d targets met" % (len(measured) - failures, len(measured)))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
