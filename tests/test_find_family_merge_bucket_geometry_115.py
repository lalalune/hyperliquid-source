"""Bucket-count geometry: rehash_map(0) dropped every node and a
zero NameTable bucket count crashed the >20 hash walk raw."""
import sys
sys.path.insert(0, "tools")
import find_family_merge_115 as m

def refused(label, fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError(label)

src = m.OptionsMap(2)
src.index("a").set("1")
src.index("b").set("2")
for bad in (0, True, 2.0, "8"):
    refused("rehash_map %r" % (bad,), lambda b=bad: m.rehash_map(src, b))
    assert src.items() == [("b", "2"), ("a", "1")]
    assert (src.element_count, src.bucket_count) == (2, 2)
refused("rehash_map huge", lambda: m.rehash_map(src, 1 << 61))
m.rehash_map(src, 8)
assert src.bucket_count == 8 and m.map_find_name(src, "a").value == "1"

for bad in (0, -3, True, 2.0):
    refused("NameTable %r" % (bad,),
            lambda b=bad: m.NameTable([], bucket_count=b))
nodes = [m.TableNode("n%d" % i) for i in range(25)]
table = m.NameTable(nodes, bucket_count=4)
out = [""]
assert m.name_lookup("n7", table, out) is nodes[7] and out == ["n7"]
table.bucket_count = 0
refused("mutated bucket_count", lambda: m.name_lookup("n7", table, [""]))
print("ok")
