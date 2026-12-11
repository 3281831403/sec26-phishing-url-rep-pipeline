"""URL reputation triage pipeline.

Stages exchange plain dicts.  The shapes below are the public contract::

    Record = {"id": int, "ts": int, "host": str, "path": str, "userinfo": bool,
              "source": str}
    Hit    = {"id": int, "ts": int, "host": str, "verdict": str}
    Spec   = {"host": str, "verdict": str, "limit": int}

Verdict names are benign, suspicious and malicious.  Abstract work is counted by
the caller supplied Ops object: a stage counts one unit per item it touches, and
no module keeps a module level counter, so accounting stays reproducible.
"""

__all__ = ["Ops", "__version__"]

__version__ = "1"


class Ops:
    """Accumulates abstract work units."""

    __slots__ = ("ops",)

    def __init__(self):
        self.ops = 0

    def count(self, amount=1):
        amount = int(amount)
        if amount > 0:
            self.ops += amount

    def reset(self):
        self.ops = 0

    def __repr__(self):  # pragma: no cover - debugging aid
        return "Ops(ops=%d)" % self.ops
