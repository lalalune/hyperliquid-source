"""bucket_index must read the recorded u64 at qword width, and a
truncated bucket array must refuse instead of crashing/shortening."""
import sys
sys.path.insert(0, "tools")
import chain_histogram_snapshot_115 as m

def refused(label, fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError(label)

assert m.bucket_index(-1) == len(m.BOUNDARIES) - 1
assert m.bucket_index((1 << 64) + 5) == m.bucket_index(5)
for bad in (True, 1.5, "5"):
    refused("bucket_index %r" % (bad,), lambda b=bad: m.bucket_index(b))

h = m.Histogram()
h.record(-1)
assert h.buckets[-1] == 1 and h.max == (1 << 64) - 1 and h.count == 1
refused("record True", lambda: h.record(True))
refused("record 1.5", lambda: h.record(1.5))
assert h.count == 1

h2 = m.Histogram()
h2.record(10)
h2.buckets = [0] * 3
refused("truncated record", lambda: h2.record(100))
refused("truncated percentile", lambda: h2.percentile(50.0))
refused("truncated render", h2.render)
assert h2.count == 1

h3 = m.Histogram()
for v in (0, 0, 0, 5):
    h3.record(v)
assert h3.count == 4 and h3.buckets[0] == 3 and "Count: 4" in h3.render()
print("ok")
