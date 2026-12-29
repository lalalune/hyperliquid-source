"""heads/counts shorter than bucket_count crashed serialize raw
mid-write; a short suffix_size silently truncated multi chains."""
import sys
sys.path.insert(0, "tools")
import plain_table_index_115 as m

def refused(label, fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError(label)

def index(bucket_count, suffix_size):
    idx = m.PlainTableIndex([1, 2, 10])
    idx.bucket_count = bucket_count
    idx.total_keys = 2
    idx.suffix_size = suffix_size
    return idx

e1, e2 = m.Entry(1, 111), m.Entry(2, 222)
e1.next = e2
# Valid multi-entry bucket still serializes whole.
out = index(1, m.varint_len(2) + 8).serialize([e1], [2])
assert len(out) == 2 + 4 + 9
# Pinned arms stay: null head with count > 1, u32-masked header.
assert index(1, 9).serialize([None], [2])
idx = index((1 << 32) + 1, 0)
assert len(idx.serialize([None], [0])) == 6

for heads, counts in (([None], [0]), ([None, None, None], [0, 0, 0]),
                      ([None, None], [0]), ("ab", [0, 0]),
                      ([None, None], [0, True])):
    idx = index(2, 0)
    refused("geometry %r %r" % (heads, counts),
            lambda idx=idx, h=heads, c=counts: idx.serialize(h, c))
    assert idx.log_records == []  # refused before log/allocate
idx = index(1, 0)  # suffix_size below the count's suffix area
refused("short suffix", lambda: idx.serialize([e1], [2]))
assert idx.log_records == []
idx = index(1, 0)  # single-entry bucket with a null head
refused("null single head", lambda: idx.serialize([None], [1]))
print("ok")
