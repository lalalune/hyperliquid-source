"""bucket_count respelled after construction crashed find raw
(0/past-array) or hid every key (shrunk below the bucket array)."""
import sys
sys.path.insert(0, "tools")
import objectlibrary_registry_115 as m

def refused(label, fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError(label)

for bad in (0, 99, True, 2.0, -1):
    mp = m.UnorderedMap()
    mp.find_or_insert("alpha")
    mp.bucket_count = bad
    refused("find %r" % (bad,), lambda mp=mp: mp.find("alpha"))
    refused("find_or_insert %r" % (bad,),
            lambda mp=mp: mp.find_or_insert("beta"))
    refused("destroy %r" % (bad,), lambda mp=mp: mp.destroy())
mp = m.UnorderedMap()
for k in ("a", "b", "c", "d", "e", "f", "g", "h"):
    mp.find_or_insert(k)
assert all(mp.find(k) is not None for k in "abcdefgh")
mp.bucket_count = 1  # array is longer: keys were unreachable
refused("shrunk bucket_count", lambda: mp.find("a"))
mp.bucket_count = len(mp.buckets)
assert mp.find("a") is not None
mp.destroy()
assert mp.element_count == 0
print("ok")
