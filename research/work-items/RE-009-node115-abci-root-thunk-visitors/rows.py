"""Key, value and item layouts added to the map and list visitor models, and the source each build compiles.

A layout is the (size, alignment) pair of a RELRO leaf descriptor. LEN is the u64 leaf itself.
"""
from pathlib import Path
import re

ITEMS = Path(__file__).resolve().parent.parent
MAPS = ITEMS / "RE-002-node115-elf-root-maps"
LISTS = ITEMS / "RE-002-node115-elf-root-lists"

LEN = "len"
MAP_ROWS = [
    ((24, 8), (32, 8)), ((24, 8), (16, 8)), ((24, 8), (8, 8)), ((24, 8), (24, 8)),
    ((24, 8), (48, 8)), ((24, 8), (128, 8)), ((24, 8), (4, 4)), ((8, 8), (128, 8)),
    ((20, 1), (1, 1)), ((20, 1), (21, 1)), ((1, 1), (48, 8)), ((1, 1), (24, 8)),
    ((16, 8), (32, 8)), ((32, 1), (1, 1)), ((32, 8), (32, 1)), ((240, 8), (64, 8)),
    ((20, 1), LEN),
]
VEC_LARGE = [(22, 1), (1296, 8), (80, 8), (20, 4), (288, 8), (20, 1), (512, 8), (4, 4),
             (152, 8), (72, 8), (21, 1), (344, 8)]
VEC_SMALL = [(288, 8)]
INDEX_ROWS = [(order, key, value, state) for order in ("HKV", "HVK", "KHV", "VHK")
              for key, value in (((20, 1), (128, 8)), ((20, 1), (8, 8)), ((20, 1), LEN))
              for state in (0, 2)]


def leaf(shape, ident, length):
    if shape == LEN:
        return length
    size, align = shape
    return f"Leaf<[u{8*align}; {size//align}], {ident}>"


def maps():
    source = (MAPS / "maps.rs").read_text()
    rows = "".join("    map_%d: %s, %s;\n" % (i, leaf(k, 0, "Len"), leaf(v, 1, "Len"))
                   for i, (k, v) in enumerate(MAP_ROWS))
    out, n = re.subn(r"^maps! \{\n.*?^\}\n", lambda _: "maps! {\n" + rows + "}\n", source,
                     flags=re.M | re.S)
    assert n == 1
    return out


def lists():
    source = (LISTS / "lists.rs").read_text()
    large = ["Vec<%s>" % leaf(t, 0, "u64") for t in VEC_LARGE]
    large += ["Index<%s<%s, %s>, %d>" % (o, leaf(k, 0, "u64"), leaf(v, 1, "u64"), s)
              for o, k, v, s in INDEX_ROWS]
    small = ["Vec<%s>" % leaf(t, 0, "u64") for t in VEC_SMALL]
    for cfg, rows in (("not(small_payload)", large), ("small_payload", small)):
        text = "".join("    root_%d, size_%d: %s;\n" % (i, i, t) for i, t in enumerate(rows))
        head = "#[cfg(%s)]\nroots! {\n" % cfg
        source, n = re.subn("^" + re.escape(head) + r".*?^\}\n",
                            lambda _: head + text + "}\n", source, flags=re.M | re.S)
        assert n == 1
    return source
