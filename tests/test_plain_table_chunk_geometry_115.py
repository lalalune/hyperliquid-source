"""entries_per_chunk 0/negative never hit the equality full-test,
so one chunk grew without bound; used past cap did the same."""
import sys
sys.path.insert(0, "tools")
import plain_table_index_115 as m

def refused(label, fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError(label)

for bad in (0, -1, True, 2.0):
    refused("ChunkedStore %r" % (bad,),
            lambda b=bad: m.ChunkedStore(b))
    refused("PlainTableIndex cap %r" % (bad,),
            lambda b=bad: m.PlainTableIndex([1, 2, 10],
                                             entries_per_chunk=b))
store = m.ChunkedStore(2)
for i in range(5):
    store.append(100 + i, i)
assert [len(c) for c in store.chunks] == [2, 2, 1]
assert store.total() == 5
store.used_in_last = 5  # past cap: equality test never fires
refused("used past cap", lambda: store.append(200, 9))
assert store.total() == 5
store.used_in_last = 0  # does not spell len(last chunk) == 1
refused("used mismatch", lambda: store.append(200, 9))
store.used_in_last = 1
store.entries_per_chunk = 0
refused("mutated cap", lambda: store.append(200, 9))
store.entries_per_chunk = 2
store.chunks[0] = store.chunks[0][:1]  # short non-last chunk
refused("short earlier chunk", lambda: store.append(200, 9))
print("ok")
