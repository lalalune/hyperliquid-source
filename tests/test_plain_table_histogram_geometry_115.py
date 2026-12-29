"""Empty/unsorted boundaries crashed or mis-bucketed, and a
truncated/lengthened bucket array silently dropped buckets."""
import sys
sys.path.insert(0, "tools")
import plain_table_index_115 as m

def refused(label, fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError(label)

for bad in ([], [30, 10, 20], [10, 10], [True, 20], [10.5, 20],
            [-1, 20], "abc", None):
    refused("Histogram %r" % (bad,), lambda b=bad: m.Histogram(b))
    refused("bucket_index %r" % (bad,),
            lambda b=bad: m.bucket_index(5, b))
refused("PlainTableIndex []", lambda: m.PlainTableIndex([]))
h = m.Histogram([1, 2, 10])
for v in (0, 0, 5):
    h.record(v)
assert h.buckets == [2, 0, 1] and h.count == 3
assert m.bucket_index(9, [1, 2, 10]) == 2
for bad_buckets in ([0], [0, 0, 0, 0], [0, -1, 0], [0, True, 0]):
    h.buckets = bad_buckets
    refused("record buckets %r" % (bad_buckets,), lambda: h.record(5))
    refused("percentile buckets %r" % (bad_buckets,),
            lambda: h.percentile(50.0))
    refused("to_string buckets %r" % (bad_buckets,), h.to_string)
    assert h.count == 3  # record refused before mutating
h.buckets = [2, 0, 1]
assert h.percentile(50.0) == 0.75
print("ok")
