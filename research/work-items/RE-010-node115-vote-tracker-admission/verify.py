#!/usr/bin/env python3
"""RE-010 #3924: node #115 vote tracker 0x3691520 (slot 0x64e79a0), admission prefix interpreted on vectors.

Static only. The pinned ELF is read and its instructions are interpreted by tools/x86_115.py; it is never executed.
This re-derives every claim of README.md:

* the exact FDE extents of the tracker 0x3691520 (2,964 bytes) and of the tracker-map B-tree step 0x37cb3c0
  (554 bytes), and the witness instructions of the admission prefix 0x3691520..0x369189f;
* cases.tsv: every scenario runs 0x3691520 from its entry until it either returns (an admission error) or reaches
  0x369189f, the first instruction after the prefix (recorded as "continue"). The validator-set search and the
  tracker-map walk (compact rows or B-tree, 0x37cb3c0 interpreted) run for real. Stubbed by contract and checked
  for their arguments: the per-entry voter query 0x3f0ed80 (answered from a marker in each entry's value; every
  entry must be visited exactly once), memcmp (import slot 0x64dfb50, a real byte compare) and the clone drop
  0x36dfda0;
* corruption controls: each patched byte must change the table.

Without --write the derived table must equal cases.tsv byte for byte; --write regenerates it.
Standard library only.

    python3 research/work-items/RE-010-node115-vote-tracker-admission/verify.py [--write]
"""

import argparse
import math
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (  # noqa: E402
    HEAP_BASE, R8, R9, RAX, RCX, RDI, RDX, RSI, SHA256, Halt, Machine, decode_range, load_image,
)

TABLE = HERE / "cases.tsv"
START, SIZE = 0x3691520, 2964
STOP = 0x369189F                 # first instruction after the admission prefix
STEP, STEP_SIZE = 0x37CB3C0, 554
QUERY, DROP = 0x3F0ED80, 0x36DFDA0
TRACKER_SLOT = 0x64E79A0
MEMCMP_SLOT = 0x64DFB50          # GLOB_DAT import, not RELATIVE
MEMCMP_STUB = 0x7700000200
PANIC_SLOTS = (0x64DF520, 0x64DF848, 0x64DF4C0)
TREE_TAG = 0x8000000000000000
LIMIT = 999
# Validator set (BTreeSet<[u8; 20]>) node as searched here: keys +8 (stride 0x14), len +0xe6, edges +0xe8.
SET = dict(keys=0x8, kstride=0x14, vals=None, vstride=0, len=0xE6, edges=0xE8, parent=0x0, pidx=0xE4,
           leaf=0xE8, internal=0x148)
# Tracker map B-tree node as walked by 0x37cb3c0: values +0 (stride 0x80), keys +0x580 (stride 0xb0),
# parent +0xd10, parent index +0xd18, len +0xd1a, edges +0xd20. Compact rows: key 0xb0 then value 0x80 (0x130).
MAP = dict(keys=0x580, kstride=0xB0, vals=0x0, vstride=0x80, len=0xD1A, edges=0xD20, parent=0xD10, pidx=0xD18,
           leaf=0xD20, internal=0xD80)
ROW, KEY, VALUE = 0x130, 0xB0, 0x80
WITNESS = {
    0x3691537: "488b842460040000",   # mov 0x460(%rsp),%rax         staking (stack argument)
    0x369153F: "80b85c03000000",     # cmpb $0,0x35c(%rax)          nonzero: no membership search
    0x3691546: "741c",               # je                            zero: search the set
    0x3691551: "66bf9800",           # mov $0x98,%di                 error word
    0x3691555: "807e4000",           # cmpb $0,0x40(%rsi)            tracker enabled byte (bypass path)
    0x3691564: "4c8b80d8020000",     # mov 0x2d8(%rax),%r8           set root
    0x36915A6: "410fb780e6000000",   # movzwl 0xe6(%r8),%eax         node length
    0x36915E1: "41ffd5",             # call *%r13                    memcmp(voter, key, 20)
    0x3691636: "807e4000",           # cmpb $0,0x40(%rsi)            tracker enabled byte (member path)
    0x3691834: "e847d58700",         # call 0x3f0ed80                per-entry voter query
    0x3691859: "4881fde7030000",     # cmp $0x3e7,%rbp               at most 999 entries may hold the voter
    0x3691860: "66bf3800",           # mov $0x38,%di                 error word
    0x369187C: "7621",               # jbe 0x369189f                 continue
    0x369187E: "6641893f",           # mov %di,(%r15)                reply word
    0x3691885: "e816e50400",         # call 0x36dfda0                drop the clone
}
CONTROLS = (
    ("bypass_inverted", 0x3691546, 0x74, 0x75),            # je -> jne
    ("bypass_flag_0x35d", 0x3691541, 0x5C, 0x5D),          # cmpb $0,0x35d(%rax)
    ("enabled_0x41_bypass_path", 0x3691557, 0x40, 0x41),
    ("enabled_0x41_member_path", 0x3691638, 0x40, 0x41),
    ("member_found_ignored", 0x3691604, 0x75, 0x74),       # jne -> je after the equal compare
    ("limit_998", 0x369185C, 0xE7, 0xE6),                  # cmp $0x3e6
    ("limit_jb", 0x369187C, 0x76, 0x72),                   # jbe -> jb
    ("limit_word_0x39", 0x3691862, 0x38, 0x39),
    ("member_word_0x99", 0x3691553, 0x98, 0x99),
)

OUT, VOTER_AT, STAKING, TRACKER = HEAP_BASE + 0x100, HEAP_BASE + 0x200, HEAP_BASE + 0x1000, HEAP_BASE + 0x2000
CLONE, TIME, AREA = HEAP_BASE + 0x3000, HEAP_BASE + 0x3100, HEAP_BASE + 0x10000
MODE = 0x03
VOTER = bytes(range(0x50, 0x64))
VOTED, NOT_VOTED = 0xA1, 0xB2


def addr(i):
    """Validator addresses ordered around the voter: i < 0x50 sorts below it, i > 0x50 above it."""
    return bytes([i]) + VOTER[1:]


SETS = {
    "none": None,
    "leaf_member": (0, [addr(0x20), addr(0x40), VOTER, addr(0x60), addr(0x70)]),
    "leaf_below_all": (0, [addr(0x60), addr(0x61), addr(0x62)]),
    "leaf_above_all": (0, [addr(0x20), addr(0x21), addr(0x22)]),
    "leaf_between": (0, [addr(0x20), addr(0x40), addr(0x60), addr(0x70)]),
    "leaf_last_byte_differs": (0, [addr(0x20), VOTER[:19] + bytes([VOTER[19] ^ 1]), addr(0x70)]),
    # max_leaf 2: six members give leaves [0,1] [3] [5] under separators 2 and 4; seven give [0,1] [3,4] [6].
    "tree_member_root": (1, [addr(0x10), addr(0x20), VOTER, addr(0x60), addr(0x70), addr(0x71)]),
    "tree_member_leaf": (1, [addr(i) for i in (0x10, 0x20, 0x30, 0x40)] + [VOTER] + [addr(0x60), addr(0x70)]),
    "tree_absent": (1, [addr(i) for i in (0x10, 0x20, 0x30, 0x40, 0x60, 0x70, 0x71)]),
}

# name, bypass byte, set, enabled byte, map form, entries, voted
SCENARIOS = []
for s in SETS:
    SCENARIOS.append(("set_%s" % s, 0, s, 1, "rows", 3, 0))
SCENARIOS += [
    ("bypass_set_none", 1, "none", 1, "rows", 3, 0),
    ("bypass_set_absent", 1, "leaf_between", 1, "rows", 3, 0),
    ("bypass_byte_ff_set_none", 0xFF, "none", 1, "rows", 3, 0),
    ("disabled_member", 0, "leaf_member", 0, "rows", 3, 0),
    ("disabled_absent", 0, "leaf_between", 0, "rows", 3, 0),
    ("disabled_bypass", 1, "none", 0, "rows", 3, 0),
    ("enabled_byte_ff_member", 0, "leaf_member", 0xFF, "rows", 3, 0),
    ("enabled_byte_ff_bypass", 1, "none", 0xFF, "rows", 3, 0),
]
for form in ("rows", "rows_wrapped", "tree"):
    for n, k in ((0, 0), (1, 0), (1, 1), (5, 3), (999, 999), (1000, 999), (1000, 1000), (1001, 1001),
                 (1001, 999)):
        if form == "rows_wrapped" and n < 2:
            continue
        SCENARIOS.append(("count_%s_%d_of_%d" % (form, k, n), 1, "none", 1, form, n, k))
SCENARIOS += [
    ("count_member_path_1000_of_1000", 0, "leaf_member", 1, "rows", 1000, 1000),
    ("count_member_path_999_of_1000", 0, "tree_member_leaf", 1, "tree", 1000, 999),
    ("count_absent_1000_of_1000", 0, "leaf_between", 1, "rows", 1000, 1000),
    ("count_disabled_1000_of_1000", 1, "none", 0, "tree", 1000, 1000),
]
HEADER = "scenario\tbypass\tset\tenabled\tmap\tentries\tvoted\tresult\tset_compares\tvisits\tdrop"


def split(count, groups):
    base, extra = divmod(count, groups)
    return [base + (1 if j < extra else 0) for j in range(groups)]


class Heap:
    def __init__(self, m):
        self.m = m
        self.at = AREA

    def take(self, size, fill=0x5A):
        addr_ = self.at
        self.at += (size + 0xF) & ~0xF
        self.m.memory.put_bytes(addr_, bytes([fill]) * size)
        return addr_


def build_tree(heap, items, layout, max_leaf=11, max_children=12):
    """Bottom-up B-tree over `items` (list of (key bytes, value bytes or None)) in order. Returns (root, height)."""
    m = heap.m
    w = m.memory.write

    def node(entries, children):
        n = heap.take(layout["internal"] if children else layout["leaf"])
        w(n + layout["parent"], 8, 0)
        w(n + layout["len"], 2, len(entries))
        for i, (k, v) in enumerate(entries):
            m.memory.put_bytes(n + layout["keys"] + layout["kstride"] * i, k)
            if v is not None:
                m.memory.put_bytes(n + layout["vals"] + layout["vstride"] * i, v)
        for i, c in enumerate(children or ()):
            w(n + layout["edges"] + 8 * i, 8, c)
            w(c + layout["parent"], 8, n)
            w(c + layout["pidx"], 2, i)
        return n

    count = len(items)
    leaves = -(-(count + 1) // (max_leaf + 1))
    nodes, seps, pos = [], [], 0
    for j, s in enumerate(split(count - (leaves - 1), leaves)):
        nodes.append(node(items[pos:pos + s], None))
        pos += s
        if j < leaves - 1:
            seps.append(items[pos])
            pos += 1
    height = 0
    while len(nodes) > 1:
        groups = -(-len(nodes) // max_children)
        new_nodes, new_seps, pos = [], [], 0
        for j, s in enumerate(split(len(nodes), groups)):
            new_nodes.append(node(seps[pos:pos + s - 1], nodes[pos:pos + s]))
            if j < groups - 1:
                new_seps.append(seps[pos + s - 1])
            pos += s
        nodes, seps = new_nodes, new_seps
        height += 1
    return nodes[0], height


def entry(i, voted):
    key = bytes((0x30 + i * 3 + j) & 0xFF for j in range(KEY - 4)) + i.to_bytes(4, "big")
    value = i.to_bytes(4, "little") + bytes([VOTED if voted else NOT_VOTED]) + bytes(
        (0x11 * i + j) & 0xFF for j in range(VALUE - 5))
    return key, value


def is_voted(i, n, k):
    """k of n entries, spread: i -> i * mult mod n is a permutation for a multiplier coprime to n."""
    if not n:
        return False
    mult = next(p for p in (7, 17, 19, 23) if math.gcd(p, n) == 1)
    return (i * mult) % n < k


def run(image, scenario, patches=None):
    name, bypass, set_name, enabled, form, n, k = scenario
    m = Machine(image, patches)
    m.memory.reset()
    m.step_limit = 2000000
    w = m.memory.write
    rel = image.relative()
    m.memory.statics[MEMCMP_SLOT] = MEMCMP_STUB
    for slot in PANIC_SLOTS:
        m.memory.statics[slot] = rel[slot]
    m.real = frozenset({STEP})
    log = {"compares": 0, "visits": [], "drop": "-"}
    heap = Heap(m)
    values = {}

    class Reached(Exception):
        pass

    def memcmp(mm):
        a = m.memory.bytes_at(mm.regs[RDI], mm.regs[RDX])
        b = m.memory.bytes_at(mm.regs[RSI], mm.regs[RDX])
        if mm.regs[RDI] != VOTER_AT or mm.regs[RDX] != 20:
            raise Halt("memcmp arguments")
        log["compares"] += 1
        mm.regs[RAX] = 0 if a == b else (1 if a > b else (1 << 64) - 1)

    def query(mm):
        q = m.memory.bytes_at(mm.regs[RSI], 0x2A)
        if q != b"\x01" + VOTER + b"\x01" + VOTER:
            raise Halt("query bounds")
        v = mm.regs[RDI]
        index = m.memory.read(v, 4)
        if values.get(index) != v or m.memory.bytes_at(v, VALUE) != entry(index, is_voted(index, n, k))[1]:
            raise Halt("query value pointer")
        log["visits"].append(index)
        mm.regs[RAX] = 1 if m.memory.read(v + 4, 1) == VOTED else 0

    def drop(mm):
        log["drop"] = "clone" if mm.regs[RDI] == CLONE else "%#x" % mm.regs[RDI]

    def panic(mm):
        raise Halt("panic")

    m.calls = {QUERY: query, DROP: drop}
    m.slots = {MEMCMP_STUB: memcmp}
    for slot in PANIC_SLOTS:
        m.slots[rel[slot]] = panic
    orig = m.step

    def step(row):
        if row.va == STOP:
            raise Reached()
        return orig(row)
    m.step = step

    m.memory.put_bytes(STAKING, bytes([0x77]) * 0x400)
    m.memory.put_bytes(TRACKER, bytes([0x66]) * 0x80)
    m.memory.put_bytes(VOTER_AT, VOTER)
    m.memory.put_bytes(CLONE, bytes([0xC1]) * 0xB0)
    m.memory.put_bytes(TIME, bytes(range(0xD0, 0xDC)))
    m.memory.put_bytes(OUT, bytes([0xEE]) * 0x70)
    w(STAKING + 0x35C, 1, bypass)
    spec = SETS[set_name]
    if spec is None:
        w(STAKING + 0x2D8, 8, 0)
        w(STAKING + 0x2E0, 8, 0)
    else:
        height_wanted, members = spec
        root, height = build_tree(heap, [(a, None) for a in members], SET,
                                  max_leaf=11 if height_wanted == 0 else 2, max_children=12)
        if height != height_wanted:
            raise SystemExit("set %s height %d" % (set_name, height))
        w(STAKING + 0x2D8, 8, root)
        w(STAKING + 0x2E0, 8, height)
    w(TRACKER + 0x40, 1, enabled)
    items = [entry(i, is_voted(i, n, k)) for i in range(n)]
    if sum(is_voted(i, n, k) for i in range(n)) != k:
        raise SystemExit("voted pattern")
    if form == "tree":
        if n:
            root, height = build_tree(heap, items, MAP)
        else:
            root, height = 0, 0
        w(TRACKER + 0x0, 8, TREE_TAG)
        w(TRACKER + 0x8, 8, root)
        w(TRACKER + 0x10, 8, height)
        w(TRACKER + 0x18, 8, n)
        if n:
            stack = [(root, height)]
            while stack:
                nd, h = stack.pop()
                for i in range(m.memory.read(nd + MAP["len"], 2)):
                    v = nd + MAP["vals"] + VALUE * i
                    values[m.memory.read(v, 4)] = v
                if h:
                    for i in range(m.memory.read(nd + MAP["len"], 2) + 1):
                        stack.append((m.memory.read(nd + MAP["edges"] + 8 * i, 8), h - 1))
        shape = "tree,height=%d" % height
    else:
        cap = n + 3
        head = 0 if form == "rows" else cap - max(1, n // 2)
        buf = heap.take(cap * ROW, 0x6B)
        for i, (kb, vb) in enumerate(items):
            row = buf + ((head + i) % cap) * ROW
            m.memory.put_bytes(row, kb + vb)
            values[i] = row + KEY
        w(TRACKER + 0x0, 8, cap)
        w(TRACKER + 0x8, 8, buf)
        w(TRACKER + 0x10, 8, head)
        w(TRACKER + 0x18, 8, n)
        shape = "%s,cap=%d,head=%d" % (form, cap, head)
    try:
        ret = m.run(START, {RDI: OUT, RSI: TRACKER, RDX: MODE, RCX: TIME, R8: VOTER_AT, R9: CLONE},
                    stack=(STAKING,))
        if ret != OUT:
            raise Halt("return value is not the reply pointer")
        word = m.memory.read(OUT, 2)
        rest = m.memory.bytes_at(OUT + 2, 0x6E)
        result = "err:%#x%s" % (word, "" if set(rest) == {0xEE} else ",written")
    except Reached:
        result = "continue" + ("" if set(m.memory.bytes_at(OUT, 0x70)) == {0xEE} else ",written")
    visits = log["visits"]
    if visits and sorted(visits) != list(range(n)):
        vis = "partial:%d" % len(visits)
    else:
        vis = "%d,each_once" % len(visits) if visits else "0"
    return [name, "%#x" % bypass, set_name, "%#x" % enabled, shape, str(n), str(k), result,
            str(log["compares"]), vis, log["drop"]]


def table(image, patches=None):
    lines = [HEADER]
    for scenario in SCENARIOS:
        try:
            lines.append("\t".join(run(image, scenario, patches)))
        except Halt as e:
            lines.append("%s\thalt:%s" % (scenario[0], e))
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = load_image()
    print("target", SHA256)
    for start, size in ((START, SIZE), (STEP, STEP_SIZE)):
        s, e = image.exact_fde(start)
        if s != start or e - s != size:
            raise SystemExit("FDE %#x: %#x..%#x" % (start, s, e))
    print("FDE extents: 0x3691520 %d bytes, 0x37cb3c0 %d bytes" % (SIZE, STEP_SIZE))
    rel = image.relative()
    if rel.get(TRACKER_SLOT) != START or MEMCMP_SLOT in rel:
        raise SystemExit("slots")
    print("RELATIVE slot 0x64e79a0 -> 0x3691520; memcmp slot 0x64dfb50 is an import")
    prefix = decode_range(image, START, STOP)
    calls = sorted({r.target for r in prefix if r.op == "call"})
    if calls != sorted({STEP, QUERY, DROP}):
        raise SystemExit("prefix calls %s" % [hex(c) for c in calls])
    print("prefix 0x3691520..0x369189f: %d instructions; direct calls 0x37cb3c0, 0x3f0ed80, 0x36dfda0"
          % len(prefix))
    blob = image.blob
    for va, hexes in WITNESS.items():
        want = bytes.fromhex(hexes)
        off = image.offset(va)
        if blob[off:off + len(want)] != want:
            raise SystemExit("witness bytes differ at %#x" % va)
    print("witness instructions:", len(WITNESS))
    text = table(image)
    if "halt:" in text:
        raise SystemExit("a scenario halted:\n" + text)
    for name, va, old, new in CONTROLS:
        off = image.offset(va)
        if blob[off] != old:
            raise SystemExit("control %s: byte at %#x is %#x" % (name, va, blob[off]))
        mutated = table(image, {va: new})
        changed = sum(1 for x, y in zip(text.splitlines(), mutated.splitlines()) if x != y)
        if not changed:
            raise SystemExit("control %s undetected" % name)
        print("control %-26s %#x: %#04x -> %#04x changes %d rows" % (name, va, old, new, changed))
    body = [r.split("\t") for r in text.splitlines()[1:]]
    print("scenarios: %d; continue %d, err:0x98 %d, err:0x38 %d" % (
        len(body), sum(r[7] == "continue" for r in body), sum(r[7] == "err:0x98" for r in body),
        sum(r[7] == "err:0x38" for r in body)))
    if args.write:
        TABLE.write_text(text)
        print("wrote", TABLE.relative_to(ROOT))
    elif TABLE.read_text() != text:
        raise SystemExit("cases.tsv differs from the derived table")
    else:
        print("cases.tsv matches")


if __name__ == "__main__":
    main()
