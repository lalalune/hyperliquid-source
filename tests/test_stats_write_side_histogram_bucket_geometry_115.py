"""Histogram bucket-geometry checks for stats_write_side_115.

bucket_count (+0x390) is the fixed 109-boundary geometry: a mutated
count or a truncated/extended bucket array must refuse before any
field moves, not crash raw or count past the boundaries.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import stats_write_side_115 as m

CHECKS = 0


def check(cond, label):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError("check failed: " + label)


def refuses(fn, label):
    try:
        fn()
    except ValueError:
        check(True, label)
    except Exception as e:  # noqa: BLE001
        check(False, "%s (wrong %s)" % (label, type(e).__name__))
    else:
        check(False, label + " (accepted)")


# Mutated bucket_count refuses shared_init/locked_init atomically.
for bad in (0, -3, True, 2.0, 200):
    rec = m.HistogramRecord()
    rec.record(5)
    rec.bucket_count = bad
    refuses(rec.shared_init, "bucket_count %r refused on init" % (bad,))
    check(rec.count == 1 and len(rec.buckets) == len(m.BOUNDARIES),
          "init refusal leaves record intact %r" % (bad,))

# Truncated/extended bucket arrays refuse record before mutation.
rec = m.HistogramRecord()
rec.buckets = rec.buckets[:3]
refuses(lambda: rec.record(10 ** 6), "truncated buckets refused")
check(rec.count == 0, "truncated refusal leaves count intact")
rec = m.HistogramRecord()
rec.buckets = [0] * 200
refuses(lambda: rec.record(5), "extended buckets refused")
check(rec.count == 0, "extended refusal leaves count intact")

# Non-exact stored qwords refuse before the bucket increments.
rec = m.HistogramRecord()
rec.count = 1.5
refuses(lambda: rec.record(5), "non-exact count refused")
check(all(v == 0 for v in rec.buckets),
      "bucket not incremented before count refusal")
rec = m.HistogramRecord()
rec.buckets[m.bucket_index(5)] = "x"
refuses(lambda: rec.record(5), "non-exact bucket counter refused")
check(rec.count == 0, "count not moved before bucket refusal")

# Genuine geometry still records and re-inits.
rec = m.HistogramRecord()
rec.record(5)
rec.record(5000)
check(rec.count == 2 and rec.minimum == 5 and rec.maximum == 5000,
      "genuine record still counts")
check(len(rec.buckets) == rec.bucket_count == len(m.BOUNDARIES),
      "bucket geometry holds")
rec.locked_init()
check(rec.count == 0 and all(v == 0 for v in rec.buckets),
      "locked init still clears")

print("%d checks pass" % CHECKS)
