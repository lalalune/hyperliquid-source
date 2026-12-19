"""crosscheck.py OUT/objects: compare probe functions that are not registered by this packet with node #115.

- drop_in_place::<[T]> of the probe's outer pair against 0x24af750 (registered by RE-009-i3910-archive-cleanup)
  and its two registered copies: an independent check that the probe's layout model is the node's.
- the probe's Vec<T>::from_iter(vec_deque::IntoIter<T>) bodies against the six unmatched 1,133-byte copies
  (0x2344d70 family): reports length and non-relocation byte differences; no match is claimed.
Offline; nothing is executed."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent / "tools"))
from relnode import Node  # noqa: E402
from relobj import members, demangle  # noqa: E402

node = Node(); objs = list(members(sys.argv[1]))


def diffs(body, rels, va):
    n = node.fde[va] - va; t = node.at(va, n); relo = {o + i for o, *_ in rels for i in range(4)}
    return n, sum(1 for i in range(min(n, len(body))) if body[i] != t[i] and i not in relo) + abs(n - len(body))


for va in (0x24af750, 0x4530ce0, 0x57dcb00, 0x2344d70):
    for ob in objs:
        for k, nm, body, rels in ob.funcs():
            d = demangle(nm)
            slice_drop = "drop_in_placeSTAhj14_" in nm
            from_iter = "spec_from_iter" in d and "IntoIter" in d and len(body) > 100
            if (va == 0x2344d70 and from_iter) or (va != 0x2344d70 and slice_drop):
                n, x = diffs(body, rels, va)
                print("%#x %d B | probe %s %d B: %d byte differences outside relocation fields" % (va, n, ob.name.split(".")[0], len(body), x))
