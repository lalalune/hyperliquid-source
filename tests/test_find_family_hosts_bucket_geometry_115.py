"""A zero NameTable bucket count crashed the >20 hash walk with a
raw ZeroDivisionError; sibling maps already refuse it."""
import sys
sys.path.insert(0, "tools")
import find_family_hosts_115 as m

def refused(label, fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError(label)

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
