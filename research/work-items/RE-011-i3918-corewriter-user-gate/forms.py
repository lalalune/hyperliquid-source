#!/usr/bin/env python3
"""RE-011 #3918: run the multi_sig_tracker and locus.vlt lookups of node #115 over multi-level B-trees and wrapped
ring buffers.

gate.py ran 0x3bf1e20 (multi_sig_tracker, Exchange+0x4018) and 0x3cb1c20 (locus.vlt, Exchange+0xa18) only on a
single B-tree leaf (height 0) and on ring buffers with head 0. Both functions take either form: an i64::MIN first
word selects the B-tree (root +8, height +0x10); any other first word is the ring-buffer capacity (buffer +8, head
+0x10, length +0x18), searched by 0x4554610 / 0x4553090. Here the two lookups and both searches run as real code on
trees of height 1 and 2 and on ring buffers whose contents wrap, for every stored key and every gap between them.
Only memcmp (GOT 0x64dfb50, an import) is served by the harness. The binary is never executed.

    python3 -B forms.py            # interpret every case and compare with forms.tsv
    python3 -B forms.py --write    # regenerate forms.tsv
"""
import argparse
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402
from x86_115 import HEAP_BASE, RAX, RDI, RDX, RSI, Halt, Machine, load_image  # noqa: E402

MSIG_FN, VLT_FN, MSIG_SEARCH, VLT_SEARCH = 0x3BF1E20, 0x3CB1C20, 0x4554610, 0x4553090
MEMCMP_SLOT, MARK = 0x64DFB50, 0x7700000000
NICHE = 0x8000000000000000
MAP, QUERY, ARENA = HEAP_BASE, HEAP_BASE + 0x100, HEAP_BASE + 0x1000
# Per map: B-tree key offset, length offset, edge offset, value stride; ring-buffer row size.
LAYOUT = {
    "msig": dict(fn=MSIG_FN, keys=0x168, len=0x246, edges=0x248, value=0x20, row=0x38),
    "vlt": dict(fn=VLT_FN, keys=0x7F0, len=0x8CE, edges=0x8D0, value=None, row=0xD0),
}


def u64(v):
    return struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF)


def key(i):
    """Stored keys are even, gaps are odd: key(2*i) and key(2*i + 1) sort in index order (memcmp order)."""
    return (0x100 + i).to_bytes(2, "big") + bytes([0x40 + i % 7]) * 18


class Arena:
    def __init__(self, mem):
        self.mem, self.at = mem, ARENA

    def put(self, data):
        at = self.at
        self.mem.put_bytes(at, data)
        self.at = (at + len(data) + 15) & ~15
        return at


def tree_shape(height, fan, leaf):
    """Sorted key indices laid out as nested (keys, children) with `fan` children per internal node."""
    counter = iter(range(10 ** 6))

    def build(h):
        if h == 0:
            return [next(counter) for _ in range(leaf)], []
        children, keys = [], []
        for c in range(fan):
            children.append(build(h - 1))
            if c < fan - 1:
                keys.append(next(counter))
        return keys, children
    return build(height)


def place_tree(arena, layout, node):
    keys, children = node
    size = layout["edges"] + (8 * 12 if children else 0)
    raw = bytearray(b"\x5a" * size)
    for i, k in enumerate(keys):
        raw[layout["keys"] + 20 * i:layout["keys"] + 20 * i + 20] = key(2 * k)
    raw[layout["len"]:layout["len"] + 2] = struct.pack("<H", len(keys))
    for i, child in enumerate(children):
        raw[layout["edges"] + 8 * i:layout["edges"] + 8 * i + 8] = u64(place_tree(arena, layout, child))
    at = arena.put(bytes(raw))
    node_addr[id(node)] = at
    return at


node_addr = {}


def tree_keys(node):
    keys, children = node
    if not children:
        return [(k, node, i) for i, k in enumerate(keys)]
    out = []
    for i, child in enumerate(children):
        out += tree_keys(child)
        if i < len(keys):
            out.append((keys[i], node, i))
    return out


class Run(Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.real = frozenset((MSIG_FN, VLT_FN, MSIG_SEARCH, VLT_SEARCH))
        self.memory.statics[MEMCMP_SLOT] = MARK

        def memcmp(mm):
            a = self.memory.bytes_at(mm.regs[RDI], mm.regs[RDX])
            b = self.memory.bytes_at(mm.regs[RSI], mm.regs[RDX])
            mm.regs[RAX] = 0 if a == b else (1 if a > b else 0xFFFFFFFF)
        self.slots[MARK] = memcmp


def run(image, which, build, query, patches=None):
    m = Run(image, patches)
    m.memory.reset(0x80000)
    expect = build(m.memory)
    m.memory.put_bytes(QUERY, query)
    try:
        rax = m.run(LAYOUT[which]["fn"], {RDI: MAP, RSI: QUERY})
    except Halt as exc:
        return "halt:%s" % exc, expect
    if which == "vlt":
        return ("true" if rax & 0xFF == 1 else "false" if rax & 0xFF == 0 else "al:%#x" % (rax & 0xFF)), expect
    return ("null" if rax == 0 else "%#x" % rax), expect


def tree_case(which, height, fan, leaf):
    layout = LAYOUT[which]
    root = tree_shape(height, fan, leaf)
    stored = tree_keys(root)

    def build(mem):
        node_addr.clear()
        arena = Arena(mem)
        at = place_tree(arena, layout, root)
        mem.put_bytes(MAP, u64(NICHE) + u64(at) + u64(height) + u64(len(stored)))
        # Expected answer per query key: the value slot of the node holding it (msig) or membership (vlt).
        return {key(2 * k): node_addr[id(n)] + (layout["value"] or 0) * i for k, n, i in stored}
    return build, [key(2 * k) for k, _, _ in stored], len(stored)


def ring_case(which, cap, head, length):
    layout = LAYOUT[which]
    row = layout["row"]

    def build(mem):
        raw = bytearray(b"\x5a" * (row * cap))
        expect = {}
        for i in range(length):
            phys = (head + i) % cap
            raw[row * phys:row * phys + 20] = key(2 * i)
            expect[key(2 * i)] = ARENA + row * phys + 0x18
        mem.put_bytes(ARENA, bytes(raw))
        mem.put_bytes(MAP, u64(cap) + u64(ARENA) + u64(head) + u64(length))
        return expect
    return build, [key(2 * i) for i in range(length)], length


def shapes():
    out = []
    for which in ("msig", "vlt"):
        for height, fan, leaf in ((1, 3, 5), (1, 12, 11), (2, 3, 4)):
            out.append(("%s-tree-h%d-f%d-l%d" % (which, height, fan, leaf), which) + tree_case(which, height, fan, leaf))
        for cap, head, length in ((8, 5, 7), (8, 0, 8), (8, 3, 8), (16, 15, 16), (6, 3, 3), (5, 4, 1), (7, 6, 2),
                                  (9, 2, 5), (32, 20, 29)):
            out.append(("%s-ring-c%d-h%d-n%d" % (which, cap, head, length), which) + ring_case(which, cap, head, length))
    return out


def cases():
    rows = []
    for name, which, build, keys, n in shapes():
        for i in range(n):
            rows.append(("%s-k%d" % (name, 2 * i), which, build, key(2 * i), True))
        for i in range(-1, n):
            q = key(2 * i + 1) if i >= 0 else bytes(20)
            rows.append(("%s-k%s" % (name, 2 * i + 1 if i >= 0 else "zero"), which, build, q, False))
    return rows


CONTROLS = (
    (0x3BF1EEC, 0x50, "msig edge offset 0x248 -> 0x250 (0x3bf1ee8)", ("msig-tree-h1-f3-l5-k0", "msig-tree-h1-f3-l5-k12")),
    (0x3CB1CD4, 0xD8, "vlt edge offset 0x8d0 -> 0x8d8 (0x3cb1cd0)", ("vlt-tree-h1-f3-l5-k0", "vlt-tree-h1-f3-l5-k12")),
    (0x3BF1F18, 0x42, "msig wrap `cmovae` -> `cmovb` (0x3bf1f16)", ("msig-ring-c8-h5-n7-k0", "msig-ring-c8-h5-n7-k10")),
    (0x45530B5, 0x42, "vlt search head wrap `cmovae` -> `cmovb` (0x45530b3)",
     ("vlt-ring-c8-h5-n7-k0", "vlt-ring-c8-h5-n7-k2")),
    (0x3BF1EDD, 0x73, "msig leaf stop `jb` -> `jae` (0x3bf1edd)", ("msig-tree-h1-f3-l5-k6", "msig-tree-h1-f3-l5-k12")),
)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = load_image()
    bad, rows, results = 0, [], {}
    stats = {"msig": [0, 0], "vlt": [0, 0]}
    for name, which, build, q, present in cases():
        got, expect = run(image, which, build, q)
        if which == "vlt":
            want = "true" if present else "false"
        else:
            want = "%#x" % expect[q] if present else "null"
        results[name] = got
        stats[which][0 if present else 1] += 1
        if got != want:
            print(name, got, "model", want)
            bad += 1
        rows.append("%s\t%s\t%s\t%s\t%s" % (name, which, q.hex(), "present" if present else "absent", got))
    print("lookups %d: msig present %d absent %d, vlt present %d absent %d"
          % (len(rows), stats["msig"][0], stats["msig"][1], stats["vlt"][0], stats["vlt"][1]))
    text = "name\tmap\tquery\tstored\tresult\n" + "\n".join(rows) + "\n"
    table = HERE / "forms.tsv"
    if args.write:
        table.write_text(text)
    elif table.read_text() != text:
        print("forms.tsv differs from a fresh interpretation")
        bad += 1
    case_map = {n: (w, b, q) for n, w, b, q, _ in cases()}
    for va, value, why, names in CONTROLS:
        changed = [n for n in names if run(image, *case_map[n], patches={va: value})[0] != results[n]]
        print("control %#x=%#04x (%s): %d of %d outcomes changed" % (va, value, why, len(changed), len(names)))
        bad += len(changed) != len(names)
    if bad:
        print("FAIL %d" % bad)
        sys.exit(1)
    print("OK")


if __name__ == "__main__":
    main()
