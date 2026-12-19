#!/usr/bin/env python3
"""RE-004 #3913: the window shapes of the node #115 perp volume writer 0x44896f0.

Reads the pinned ELF only; the binary is never executed. The writer is interpreted from its
entry to its return with tools/x86_115.py, on side 1 (so it writes both the user's window at
map value +0x28 and the DEX aggregate window at +0x2f8), marker 1 and fee-record kind 2, with
the user map hooks of RE-004-node115-volume-maker-lane-115. Unlike that packet, the windows
are not limited to deques that already hold the fill date: each case gives one window a deque
without the date row, a full deque, a 63- or 64-row deque, or a B-tree (first word i64::MIN)
of 31, 32 or 40 rows, with or without the date, and with a full target leaf. Every function the
writer reaches runs as target code except the user map (hooked as in the lane packet), the
allocator entry points (bump allocator and release log), memcpy/memmove/memset (copied) and
panic entry points (stop the case). The 14-day readers 0x3674670 and 0x5b015a0 then run on
the windows written.

    python3 research/work-items/RE-004-i3913-volume-writer-window-shapes/verify.py [--write]

--write regenerates cases.tsv; without it the file must equal the regenerated text.
"""

import hashlib
import importlib.util
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "lane_verify", ROOT / "research/work-items/RE-004-node115-volume-maker-lane-115/verify.py")
lane = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lane)

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DATE = lane.DATE
H = x.HEAP_BASE
I64_MIN = 1 << 63
USER_AT, AGG_AT = lane.ENTRY + 0x28, lane.DEX + 0x2F8
FIXTURE_LOW, FIXTURE_HIGH = H + 0x8000, H + 0x40000      # windows we lay out
ALLOC_LOW, ALLOC_HIGH = H + 0x40000, H + 0x300000        # bump allocator
USED = ALLOC_HIGH - H
LEAF, INTERNAL, CAP = 0xE8, 0x148, 11

ALLOC_SLOT, DEALLOC_SLOT, REALLOC_SLOT = 0x64DF480, 0x64DF4A0, 0x64DF588   # 0x6355830, 0x635de30, 0x635a7a0
# Panic and allocation-failure entries, and the allocator entries no case should reach
# (0x64df580 aligned reallocation, 0x64df590, 0x64df598).
PANIC_SLOTS = (0x64DF490, 0x64DF498, 0x64DF580, 0x64DF590, 0x64DF598, 0x64DF4C0, 0x64DF520, 0x64DF620, 0x64DF6B8, 0x64DF730,
               0x64DF770, 0x64DF830, 0x64E4EA8)
MEMCPY, MEMMOVE, MEMSET = 0x63F0A60, 0x63F0A70, 0x63F0A90
MEMCPY_SLOT, MEMMOVE_SLOT, MEMSET_SLOT = 0x64DF508, 0x64DF568, 0x64DF750      # GLOB_DAT
MARK_ALLOC, MARK_DEALLOC, MARK_PANIC = x.MARK_BASE + 0x500, x.MARK_BASE + 0x600, x.MARK_BASE + 0x700
MARK_COPY, MARK_SET, MARK_REALLOC = x.MARK_BASE + 0x800, x.MARK_BASE + 0x900, x.MARK_BASE + 0xA00
_GOT = {}


def got_values(image):
    if not _GOT:
        got = image.named[".got"]
        low, high = got["address"], got["address"] + got["size"]
        _GOT.update({slot: value for slot, value in image.relative().items() if low <= slot < high})
    return _GOT


def require(condition, label):
    if not condition:
        raise ValueError(label)


class Panic(Exception):
    pass


class Everything:
    """Every direct call target runs as target code except the hooked ones."""

    def __init__(self, hooked):
        self.hooked = frozenset(hooked)

    def __contains__(self, target):
        return target < x.MARK_BASE and target not in self.hooked

    def __or__(self, other):
        return self


# ---------------------------------------------------------------- fixtures

def rows_for(spec):
    """Distinct (date, lane0, lane1) rows for a spec: count rows, every second day, ending so
    that the fill date is present or absent as asked."""
    count, present, base = spec["count"], spec["present"], spec.get("base", 0)
    if spec.get("dates") is not None:
        dates = list(spec["dates"])
    else:
        # dates DATE - 2*(count-1) .. DATE step 2 (present) or shifted by one (absent)
        last = DATE if present else DATE + 1
        dates = [last - 2 * (count - 1 - i) for i in range(count)]
    return [(d, 1_000 * (i + 1) + base, 7 * (i + 1) + base) for i, d in enumerate(dates)]


class Heap:
    def __init__(self, mem):
        self.mem = mem
        self.next = FIXTURE_LOW
        self.blocks = {}

    def take(self, size, align=16):
        self.next = (self.next + align - 1) & -align
        at = self.next
        self.next += size
        require(self.next <= FIXTURE_HIGH, "fixture area")
        self.mem.put_bytes(at, bytes(size))
        self.blocks[at] = size
        return at


def put_deque(mem, heap, at, rows, cap, head):
    require(len(rows) <= cap, "deque rows fit")
    ptr = heap.take(24 * cap, 8) if cap else 8
    if cap:
        mem.put_bytes(ptr, bytes([0xA5]) * (24 * cap))
    for i, (date, l0, l1) in enumerate(rows):
        mem.put_bytes(ptr + 24 * ((head + i) % cap), struct.pack("<iIQQ", date, 0, l0, l1))
    mem.put_bytes(at, struct.pack("<4Q", cap, ptr, head if cap else 0, len(rows)))


def put_tree(mem, heap, at, rows, leaves):
    """Height-1 B-tree: leaves[i] keys per leaf, one separator between consecutive leaves."""
    require(sum(leaves) + len(leaves) - 1 == len(rows), "tree layout")
    root = heap.take(INTERNAL, 8)
    mem.put_bytes(root, bytes([0xA5]) * INTERNAL)
    pos = 0
    nodes = []
    seps = []
    for k, n in enumerate(leaves):
        leaf = heap.take(LEAF, 8)
        mem.put_bytes(leaf, bytes([0xA5]) * LEAF)
        for i in range(n):
            date, l0, l1 = rows[pos + i]
            mem.put_bytes(leaf + 16 * i, struct.pack("<QQ", l0, l1))
            mem.write(leaf + 0xB8 + 4 * i, 4, date)
        mem.write(leaf + 0xB0, 8, root)
        mem.write(leaf + 0xE4, 2, k)
        mem.write(leaf + 0xE6, 2, n)
        nodes.append(leaf)
        pos += n
        if k < len(leaves) - 1:
            seps.append(rows[pos])
            pos += 1
    for i, (date, l0, l1) in enumerate(seps):
        mem.put_bytes(root + 16 * i, struct.pack("<QQ", l0, l1))
        mem.write(root + 0xB8 + 4 * i, 4, date)
    mem.write(root + 0xB0, 8, 0)
    mem.write(root + 0xE6, 2, len(seps))
    for i, leaf in enumerate(nodes):
        mem.write(root + 0xE8 + 8 * i, 8, leaf)
    mem.put_bytes(at, struct.pack("<4Q", I64_MIN, root, 1, len(rows)))


def put_window(mem, heap, at, spec):
    rows = rows_for(spec)
    if spec["kind"] == "deque":
        put_deque(mem, heap, at, rows, spec["cap"], spec.get("head", 0))
    else:
        put_tree(mem, heap, at, rows, spec["leaves"])
    return rows


def read_tree(mem, node, height, parent, index, out, stats):
    length = mem.read(node + 0xE6, 2)
    require(1 <= length <= CAP, "node length %d" % length)
    if parent is not None:
        require(mem.read(node + 0xB0, 8) == parent and mem.read(node + 0xE4, 2) == index,
                "parent link of node %#x" % node)
        require(length >= 5, "non-root node below minimum")
    stats["nodes"] += 1
    for i in range(length + 1):
        if height:
            read_tree(mem, mem.read(node + 0xE8 + 8 * i, 8), height - 1, node, i, out, stats)
        if i < length:
            date = mem.read(node + 0xB8 + 4 * i, 4)
            date -= (1 << 32) if date & 0x80000000 else 0
            l0, l1 = struct.unpack("<QQ", mem.bytes_at(node + 16 * i, 16))
            out.append((date, l0, l1))


def read_window(mem, at):
    """(kind, rows in key order, shape) of a window: deque (cap, head) or tree (height, nodes)."""
    w0, w1, w2, w3 = struct.unpack("<4Q", mem.bytes_at(at, 32))
    if w0 == I64_MIN:
        rows, stats = [], {"nodes": 0}
        if w1:
            read_tree(mem, w1, w2, None, 0, rows, stats)
        require(len(rows) == w3, "tree length word")
        return "tree", tuple(rows), (w2, stats["nodes"])
    rows = []
    for i in range(w3):
        date, _, l0, l1 = struct.unpack("<iIQQ", mem.bytes_at(w1 + 24 * ((w2 + i) % w0), 24))
        rows.append((date, l0, l1))
    return "deque", tuple(rows), (w0, w2)


# ---------------------------------------------------------------- run

class ShapeWriter(lane.Writer):
    def __init__(self, image, label, user, agg, patches=None):
        super().__init__(image, False, 1, 1, patches)
        self.case = label
        m = self.m
        mem = m.memory
        # Keep the lane fixture's hooks; clear its memory and lay the DEX, fill and map value
        # out again with the windows of this case.
        mem.reset(USED)
        self._layout(mem, user, agg)
        self.heap_next = ALLOC_LOW
        self.allocs, self.frees, self.reallocs = {}, [], 0
        # Every R_X86_64_RELATIVE slot of .got holds its loaded value, so indirect calls through
        # slots that are not hooked below reach their #115 targets as target code.
        mem.statics.update(got_values(image))
        for slot, mark in ((MEMCPY_SLOT, MARK_COPY), (MEMMOVE_SLOT, MARK_COPY), (MEMSET_SLOT, MARK_SET)):
            mem.statics[slot] = mark
        mem.statics[lane.DATE_SLOT] = lane.MARK_DATE
        m.slots[MARK_COPY] = self.on_copy
        m.slots[MARK_SET] = self.on_set
        mem.statics[ALLOC_SLOT] = MARK_ALLOC
        mem.statics[DEALLOC_SLOT] = MARK_DEALLOC
        mem.statics[REALLOC_SLOT] = MARK_REALLOC
        m.slots[MARK_REALLOC] = self.on_realloc
        for slot in PANIC_SLOTS:
            if slot != lane.DATE_SLOT:
                mem.statics[slot] = MARK_PANIC + (slot & 0xFFF)
                m.slots[MARK_PANIC + (slot & 0xFFF)] = self.on_panic
        m.slots[MARK_ALLOC] = self.on_alloc
        m.slots[MARK_DEALLOC] = self.on_dealloc
        m.calls.update({MEMCPY: self.on_copy, MEMMOVE: self.on_copy, MEMSET: self.on_set})
        m.real = Everything(set(m.calls))

    def _layout(self, mem, user, agg):
        heap = Heap(mem)
        w = mem.write
        mem.put_bytes(lane.DEX, bytes(0x600))
        w(lane.DEX + 0x378, 8, I64_MIN)
        w(lane.DEX + 0x4E0, 8, lane.f64(lane.RATE))
        w(lane.DEX + 0x98, 8, 0x1111)
        w(lane.DEX + 0xA0, 8, 0x2222)
        f = lane.FILL
        mem.put_bytes(f, bytes(0x280))
        w(f + 0x240, 8, lane.PRICE)
        w(f + 0x248, 8, lane.ASSET)
        w(f + 0x250, 8, lane.SIZE)
        w(f + 0x258, 8, lane.NOTIONAL)
        w(f + 0x268, 4, DATE)
        w(f + 0x274, 1, 1)
        w(f + 0x275, 1, lane.DECOY)
        for k in (0, 1):
            w(f + 0x120 * k + 0x30, 8, 2)
            mem.put_bytes(f + 0x120 * k + 0xF8, lane.USERS[k])
        mem.put_bytes(lane.ENTRY, bytes(0xA0))
        for k, value in enumerate(lane.COUNTERS):
            w(lane.ENTRY + 0x50 + 8 * k, 8, value)
        self.rows_before = (put_window(mem, heap, USER_AT, user), put_window(mem, heap, AGG_AT, agg))
        self.fixture_blocks = dict(heap.blocks)
        self.shape_before = (read_window(mem, USER_AT), read_window(mem, AGG_AT))

    def snapshot(self, mem):
        return None

    def on_alloc(self, m):
        """Slot 0x64df480 (0x6355830) takes the size alone in rdi."""
        size = m.regs[x.RDI]
        require(0 < size < 0x100000, "alloc size %#x" % size)
        self.on_alloc_size(m, size)

    def on_realloc(self, m):
        old, size = m.regs[x.RDI], m.regs[x.RSI]
        known = self.allocs.get(old, self.fixture_blocks.get(old))
        require(known is not None and 0 < size < 0x100000, "realloc of %#x to %#x" % (old, size))
        data = m.memory.bytes_at(old, min(known, size))
        self.on_alloc_size(m, size)
        m.memory.put_bytes(m.regs[x.RAX], data)
        self.frees.append(old)
        m.memory.put_bytes(old, bytes([0x5A]) * known)
        self.reallocs += 1

    def on_alloc_size(self, m, size):
        at = (self.heap_next + 15) & -16
        self.heap_next = at + size
        require(self.heap_next <= ALLOC_HIGH, "allocator area")
        m.memory.put_bytes(at, bytes([0xA5]) * size)
        self.allocs[at] = size
        m.regs[x.RAX] = at

    def on_dealloc(self, m):
        at, size = m.regs[x.RDI], m.regs[x.RSI]
        known = self.allocs.get(at, self.fixture_blocks.get(at))
        require(known is not None and size <= known, "dealloc of %#x size %#x" % (at, size))
        self.frees.append(at)
        m.memory.put_bytes(at, bytes([0x5A]) * size)

    def on_copy(self, m):
        dst, src, n = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        m.memory.put_bytes(dst, m.memory.bytes_at(src, n)) if n else None
        m.regs[x.RAX] = dst

    def on_set(self, m):
        dst, byte, n = m.regs[x.RDI], m.regs[x.RSI] & 0xFF, m.regs[x.RDX]
        m.memory.put_bytes(dst, bytes([byte]) * n) if n else None
        m.regs[x.RAX] = dst

    def on_panic(self, m):
        raise Panic("panic entry reached")

    def run(self):
        m = self.m
        m.run(lane.WRITER, {x.RDI: lane.DEX, x.RSI: lane.FILL, x.RDX: 1, x.RCX: lane.STATE})
        after = (read_window(m.memory, USER_AT), read_window(m.memory, AGG_AT))
        counters = tuple(m.memory.read(lane.ENTRY + 0x50 + 8 * k, 8) - lane.COUNTERS[k] for k in range(3))
        user0 = m.run(lane.USER_READER, {x.RDI: USER_AT, x.RSI: DATE + 1, x.RDX: 14})
        user1 = m.regs[x.RDX]
        agg0 = m.run(lane.DEX_READER, {x.RDI: lane.DEX, x.RSI: DATE + 1, x.RDX: 14})
        require(tuple(c[0] for c in self.calls) == ("hash", "find", "insert"), "one map lookup")
        live = {a for a in self.allocs if a not in self.frees}
        return {"after": after, "counters": counters, "read": (user0, user1, agg0),
                "allocs": len(self.allocs), "frees": len(self.frees), "live": len(live)}


# ---------------------------------------------------------------- cases

def deque(count, present, cap, head=0, base=0, dates=None):
    return {"kind": "deque", "count": count, "present": present, "cap": cap, "head": head,
            "base": base, "dates": dates}


def tree(count, present, leaves, base=0, dates=None):
    return {"kind": "tree", "count": count, "present": present, "leaves": leaves, "base": base,
            "dates": dates}


SMALL_AGG = deque(2, True, 4, 3, base=500)
SMALL_USER = deque(3, True, 8, 6)
MIDDLE = (DATE - 9, DATE - 5, DATE + 2, DATE + 6)
FULL_LEAF_40 = [DATE - 120 + 3 * i for i in range(40)]

CASES = [
    ("user deque append", deque(3, False, 8, 6), SMALL_AGG),
    ("user deque middle", deque(4, False, 8, 6, dates=MIDDLE), SMALL_AGG),
    ("user deque full", deque(4, False, 4, 2), SMALL_AGG),
    ("user deque 63 absent", deque(63, False, 64, 10), SMALL_AGG),
    ("user deque 64 present", deque(64, True, 64, 10), SMALL_AGG),
    ("user deque 64 absent", deque(64, False, 64, 10), SMALL_AGG),
    ("user tree 40 present", tree(40, True, [9, 9, 9, 10]), SMALL_AGG),
    ("user tree 40 absent", tree(40, False, [9, 9, 9, 10]), SMALL_AGG),
    ("user tree 40 absent full leaf", tree(40, False, [8, 7, 11, 11]), SMALL_AGG),
    ("user tree 32 present", tree(32, True, [7, 7, 7, 8]), SMALL_AGG),
    ("user tree 31 present", tree(31, True, [7, 7, 7, 7]), SMALL_AGG),
    ("user tree 31 absent", tree(31, False, [7, 7, 7, 7]), SMALL_AGG),
    ("aggregate deque empty", SMALL_USER, deque(0, False, 0, base=500)),
    ("aggregate deque 64 absent", SMALL_USER, deque(64, False, 64, 5, base=500)),
    ("aggregate tree 40 absent", SMALL_USER, tree(40, False, [9, 9, 9, 10], base=500)),
    ("aggregate tree 31 present", SMALL_USER, tree(31, True, [7, 7, 7, 7], base=500)),
]


def run_all(image, patches=None):
    rows, seen = {}, set()
    for label, user, agg in CASES:
        run = ShapeWriter(image, label, user, agg, patches)
        try:
            result = run.run()
            result["before"] = run.shape_before
            rows[label] = result
        except (x.Halt, ValueError, x.EvidenceError, Panic) as error:
            rows[label] = ("stopped", type(error).__name__, str(error))
        seen |= run.m.seen
    return rows, seen


# ---------------------------------------------------------------- model and checks

def expected(spec, rows, deltas):
    """(kind, rows) after one credit: a tree under 32 rows becomes a deque first; a deque that
    lacks the date and holds 64 or more rows becomes a tree; the date row is created with zero
    lanes when absent; the deltas are added to its lanes."""
    kind = spec["kind"]
    if kind == "tree" and len(rows) < 32:
        kind = "deque"
    dates = [r[0] for r in rows]
    present = DATE in dates
    if kind == "deque" and not present and len(rows) >= 64:
        kind = "tree"
    table = {d: (l0, l1) for d, l0, l1 in rows}
    l0, l1 = table.get(DATE, (0, 0))
    table[DATE] = (l0 + deltas[0], l1 + deltas[1])
    return kind, tuple((d,) + table[d] for d in sorted(table))


def window_sums(rows, lanes):
    picked = [r for r in rows if DATE - 13 <= r[0] <= DATE]
    return tuple(sum(r[1 + k] for r in picked) for k in lanes)


def amounts(image):
    a, b, _ = lane.amounts(image, False)
    return a, b


def check_rows(image, rows):
    a, b = amounts(image)
    for label, user, agg in CASES:
        row = rows[label]
        require(not isinstance(row, tuple), "%s: %r" % (label, row))
        (bu, ru, _), (ba, ra, _) = row["before"]
        (ku, au, _), (ka, aa, _) = row["after"]
        require((bu, ba) == (user["kind"], agg["kind"]), label + ": fixture kinds")
        want_u = expected(user, ru, (0, a))          # side 1, marker 1: user lane 1 gets A
        want_a = expected(agg, ra, (a, b))           # side 1: aggregate gets (A, B)
        require((ku, au) == want_u, label + ": user window %r" % ((ku, len(au)),))
        require((ka, aa) == want_a, label + ": aggregate window %r" % ((ka, len(aa)),))
        require(row["counters"] == (a, b, 0), label + ": counters")
        require(row["read"] == window_sums(au, (0, 1)) + window_sums(aa, (0,)), label + ": 14-day readers")
        require(row["live"] + row["frees"] >= row["allocs"], label + ": allocator log")


# (address, original byte, replacement, label): each must change some case's observation.
CONTROLS = [
    (0x3CD6260, 0x20, 0x1F, "user window: tree kept at 31 rows"),
    (0x3CD639F, 0x3F, 0x40, "user window: deque kept at 64 rows"),
    (0x3CD2E00, 0x20, 0x1F, "aggregate window: tree kept at 31 rows"),
    (0x3CD2F3F, 0x3F, 0x40, "aggregate window: deque kept at 64 rows"),
    (0x3CD626A, 0x85, 0x84, "user window: demotion test inverted"),
    (0x3F182AD, 0xC0, 0xC9, "new deque row lanes not zeroed"),
]

FDES = {lane.WRITER: 0x448A362, 0x3CD6230: 0x3CD65F2, 0x3CD2DD0: 0x3CD3192, 0x3F18230: 0x3F18316,
        0x3F163B0: 0x3F16496, 0x4551C20: 0x4551D60, 0x4548860: 0x454895D, 0x370E6A0: 0x370E7C2,
        0x3DB76C0: 0x3DB7931, 0x3DD4200: 0x3DD4471, 0x390E190: 0x390E53A, 0x3880090: 0x388022D,
        0x387DF20: 0x387E0BD, 0x3674670: 0x3674A39, 0x5B015A0: 0x5B01891}

FACTS = [
    (0x3CD624D, "4c8b2e", "movq (%rsi),%r13: window word 0"),
    (0x3CD6250, "488b4618", "movq 0x18(%rsi),%rax: row count"),
    (0x3CD6257, "48f7d9", "negq %rcx: overflows only for i64::MIN (tree)"),
    (0x3CD625D, "4883f820", "cmpq $0x20,%rax"),
    (0x3CD6261, "0f92c2", "setb %dl: tree with fewer than 32 rows is collected into a deque"),
    (0x3CD62F7, "e8c4130e00", "callq 0x3db76c0: collect the tree"),
    (0x3CD638D, "e88eb88700", "callq 0x4551c20: binary search of the deque"),
    (0x3CD639B, "49837e183f", "cmpq $0x3f,0x18(%r14)"),
    (0x3CD63A0, "0f868a000000", "jbe: an absent date with 64 or more rows converts the deque"),
    (0x3CD63DE, "e8ad9cbaff", "callq 0x3880090: build the tree from the deque"),
    (0x3CD64E3, "0fb7b8e6000000", "movzwl 0xe6(%rax),%edi: tree node length"),
    (0x3CD6505, "3bac90bc000000", "cmpl 0xbc(%rax,%rdx,4),%ebp: node keys at +0xb8"),
    (0x3CD6539, "488b84d0e8000000", "movq 0xe8(%rax,%rdx,8),%rax: child edges at +0xe8"),
    (0x3CD2DFD, "4883f820", "cmpq $0x20,%rax (aggregate)"),
    (0x3CD2E97, "e864131000", "callq 0x3dd4200: collect the aggregate tree"),
    (0x3CD2F3B, "49837e183f", "cmpq $0x3f,0x18(%r14) (aggregate)"),
    (0x3CD2F7E, "e89dafbaff", "callq 0x387df20: build the aggregate tree"),
    (0x3F18286, "e815647fff", "callq 0x370e6a0: tree insertion with zero lanes"),
    (0x3F18299, "48c1e304", "shlq $0x4,%rbx: 16-byte tree values"),
    (0x3F182AB, "0f57c0", "xorps %xmm0,%xmm0"),
    (0x3F182AE, "0f11442408", "movups %xmm0,0x8(%rsp): new deque row lanes are zero"),
    (0x3F182BC, "e89f056300", "callq 0x4548860: deque insertion"),
]


def static_facts(image):
    for start, end in FDES.items():
        require(image.exact_fde(start) == (start, end), "FDE %#x" % start)
    for va, hexbytes, text in FACTS:
        data = bytes.fromhex(hexbytes)
        require(lane.raw(image, va, len(data)) == data, "bytes at %#x (%s): %s" % (
            va, text, lane.raw(image, va, len(data)).hex()))
    return len(FDES), len(FACTS)


def fmt_rows(rows):
    return ",".join("%d:%d:%d" % r for r in rows) or "-"


def tsv(rows, a, b):
    lines = ["# RE-004-i3913-volume-writer-window-shapes: 0x44896f0 window cases interpreted by verify.py",
             "# side 1, marker 1, fill date %d, notional %d, DEX +0x4e0 %r; readers' today %d" % (
                 DATE, lane.NOTIONAL, lane.RATE, DATE + 1),
             "# label, window (user = map value +0x28, aggregate = DEX +0x2f8), kind before, rows before"
             " (date:lane0:lane1), kind after, rows after, shape after (deque: capacity/head; tree:"
             " height/nodes), then for the user window 0x3674670 lane 0 and lane 1 and for the"
             " aggregate window 0x5b015a0",
             "# amounts: A (user lane 1 and aggregate lane 0) and B (aggregate lane 1)",
             "amounts\t%d\t%d" % (a, b)]
    for label, _, _ in CASES:
        row = rows[label]
        for k, name in enumerate(("user", "aggregate")):
            kb, rb, _ = row["before"][k]
            ka, ra, sa = row["after"][k]
            read = row["read"][:2] if k == 0 else row["read"][2:]
            lines.append("\t".join([label, name, kb, fmt_rows(rb), ka, fmt_rows(ra), "%d/%d" % sa]
                                   + [str(v) for v in read]))
    return "\n".join(lines) + "\n"


def check(write=False):
    image = x.load_image(x.BINARY, SHA)
    fdes, facts = static_facts(image)
    rows, seen = run_all(image)
    check_rows(image, rows)
    base = repr(sorted((k, v if isinstance(v, tuple) else sorted(v.items())) for k, v in rows.items()))
    detected = []
    for address, original, replacement, label in CONTROLS:
        require(lane.raw(image, address, 1)[0] == original, "control byte %#x" % address)
        mutated, _ = run_all(image, {address: replacement})
        changed = repr(sorted((k, v if isinstance(v, tuple) else sorted(v.items())) for k, v in mutated.items()))
        require(changed != base, "control not detected: " + label)
        detected.append(label)
    text = tsv(rows, *amounts(image))
    path = HERE / "cases.tsv"
    if write:
        path.write_text(text)
    require(path.read_text() == text, "cases.tsv differs from the interpreted cases")
    ran = {}
    for va in seen:
        try:
            start, _ = image.fde(va)
        except x.EvidenceError:
            continue
        ran[start] = ran.get(start, 0) + 1
    return {
        "target_sha256": SHA,
        "fdes_checked": fdes,
        "byte_facts": facts,
        "cases": len(rows),
        "functions_run_as_target_code": len(ran),
        "distinct_instructions_run": sum(ran.values()),
        "interpreted_instructions": {"%#x" % k: ran.get(k, 0) for k in FDES},
        "controls_detected": "%d of %d" % (len(detected), len(CONTROLS)),
        "outputs_sha256": hashlib.sha256(base.encode()).hexdigest(),
        "cases_tsv_sha256": hashlib.sha256(text.encode()).hexdigest(),
    }


if __name__ == "__main__":
    print(json.dumps(check("--write" in sys.argv[1:]), indent=1))
