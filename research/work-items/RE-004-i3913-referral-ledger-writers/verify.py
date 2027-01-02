#!/usr/bin/env python3
"""RE-004 #3913: the writers of the node #115 per-user token ledger at user value +0xa0.

Reads the pinned ELF only; the binary is never executed. The two credit functions
0x3c1a3f0 (word 0 of the ledger cell) and 0x3c1a250 (word 1, plus the second map at fee state
+0x138) are interpreted from entry to return with tools/x86_115.py on deque and B-tree layouts of
the ledger. Their hybrid-map entry 0x3cd7aa0, the value accessor 0x3f14bc0, the conversions
and insertions they reach, and the second map's entries 0x3cd5840/0x3f171d0/0x3cd0da0/0x3f14f20
run as target code. Hooked: the user map of the fee state (hash 0x4717440, probe 0x3ee6280,
Entry::or_default 0x4717c50 on the occupied path only, get 0x4716f00), the allocator slots
(bump allocator), memcpy/memmove/memset, the overflow report slot 0x64e4ea8 (logged and
returned from) and the panic slots (stop the case). After the writes, the referral discount
selector 0x3c17390 runs as target code on the same ledger.

    python3 research/work-items/RE-004-i3913-referral-ledger-writers/verify.py [--write]

--write regenerates cases.tsv; without it the file must equal the regenerated text.
"""

import hashlib
import json
import pathlib
import random
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
H = x.HEAP_BASE
F, E, USER = H + 0x1000, H + 0x2000, H + 0x3000       # fee state, user value, user key
BUCKET, HASHVAL = 0x6000, 0x5555
FIXTURE_LOW, FIXTURE_HIGH = H + 0x8000, H + 0x40000
ALLOC_LOW, ALLOC_HIGH = H + 0x40000, H + 0x300000
USED = ALLOC_HIGH - H
I64_MIN = 1 << 63
U64 = (1 << 64) - 1
RATE = 0.25
USER_KEY = bytes(range(1, 21))

EXTRA, CREDIT, SELECT = 0x3C1A3F0, 0x3C1A250, 0x3C17390
HASH, FIND, OR_DEFAULT, GET = 0x4717440, 0x3EE6280, 0x4717C50, 0x4716F00
ALLOC_SLOT, DEALLOC_SLOT, REALLOC_SLOT, REPORT_SLOT = 0x64DF480, 0x64DF4A0, 0x64DF588, 0x64E4EA8
PANIC_SLOTS = (0x64DF490, 0x64DF498, 0x64DF580, 0x64DF590, 0x64DF598, 0x64DF4C0, 0x64DF520, 0x64DF620,
               0x64DF6B8, 0x64DF730, 0x64DF770, 0x64DF830)
MEMCPY, MEMMOVE, MEMSET = 0x63F0A60, 0x63F0A70, 0x63F0A90
MEMCPY_SLOT, MEMMOVE_SLOT, MEMSET_SLOT = 0x64DF508, 0x64DF568, 0x64DF750
MEMCMP_SLOT = 0x64DFB50                           # GLOB_DAT memcmp (20-byte user keys)
MB = x.MARK_BASE
MARK_ALLOC, MARK_DEALLOC, MARK_PANIC = MB + 0x500, MB + 0x600, MB + 0x700
MARK_COPY, MARK_SET, MARK_REALLOC, MARK_REPORT = MB + 0x800, MB + 0x900, MB + 0xA00, MB + 0xB00
MARK_CMP = MB + 0xC00
LOC_EXTRA, LOC_CREDIT = 0x6493948, 0x6487460      # report Locations of 0x3c1a3f0 and 0x3c1a250
LOC_SUM = 0x646E990                               # report Location of the selector's sum

# Ledger layout (observations): deque of 56-byte rows (u64 key, 48-byte value), or a B-tree
# (first word i64::MIN, root, height, length) with 48-byte values at +0, parent +0x210, u64
# keys +0x218, parent index +0x270, length +0x272, edges +0x278.
ROW, VALUE = 56, 48
LEAF, INTERNAL, CAP = 0x278, 0x2D8, 11
_GOT = {}


def require(condition, label):
    if not condition:
        raise ValueError(label)


class Panic(Exception):
    pass


class Everything:
    def __init__(self, hooked):
        self.hooked = frozenset(hooked)

    def __contains__(self, target):
        return target < MB and target not in self.hooked

    def __or__(self, other):
        return self


def got_values(image):
    if not _GOT:
        got = image.named[".got"]
        low, high = got["address"], got["address"] + got["size"]
        _GOT.update({slot: value for slot, value in image.relative().items() if low <= slot < high})
    return _GOT


def raw(image, va, count):
    offset = image.offset(va)
    return bytes(image.blob[offset:offset + count])


# ---------------------------------------------------------------- fixtures

def filler(key, word):
    """Distinct untouched words 2..5 of a fixture value (and nonzero 0/1 defaults)."""
    return (key * 0x9E3779B97F4A7C15 + word * 0x1234567) & U64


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
        self.mem.put_bytes(at, bytes([0xA5]) * size)
        self.blocks[at] = size
        return at


def put_deque(mem, heap, at, rows, cap, head):
    require(len(rows) <= cap or cap == 0 == len(rows), "deque rows fit")
    ptr = heap.take(ROW * cap, 8) if cap else 8
    for i, (key, words) in enumerate(rows):
        mem.put_bytes(ptr + ROW * ((head + i) % cap), struct.pack("<7Q", key, *words))
    mem.put_bytes(at, struct.pack("<4Q", cap, ptr, head if cap else 0, len(rows)))


def put_tree(mem, heap, at, rows, leaves):
    """Height-1 B-tree: leaves[i] keys per leaf, one separator between consecutive leaves."""
    require(sum(leaves) + len(leaves) - 1 == len(rows), "tree layout")
    root = heap.take(INTERNAL, 8)
    pos, nodes, seps = 0, [], []
    for k, n in enumerate(leaves):
        leaf = heap.take(LEAF, 8)
        for i in range(n):
            key, words = rows[pos + i]
            mem.put_bytes(leaf + VALUE * i, struct.pack("<6Q", *words))
            mem.write(leaf + 0x218 + 8 * i, 8, key)
        mem.write(leaf + 0x210, 8, root)
        mem.write(leaf + 0x270, 2, k)
        mem.write(leaf + 0x272, 2, n)
        nodes.append(leaf)
        pos += n
        if k < len(leaves) - 1:
            seps.append(rows[pos])
            pos += 1
    for i, (key, words) in enumerate(seps):
        mem.put_bytes(root + VALUE * i, struct.pack("<6Q", *words))
        mem.write(root + 0x218 + 8 * i, 8, key)
    mem.write(root + 0x210, 8, 0)
    mem.write(root + 0x272, 2, len(seps))
    for i, leaf in enumerate(nodes):
        mem.write(root + 0x278 + 8 * i, 8, leaf)
    mem.put_bytes(at, struct.pack("<4Q", I64_MIN, root, 1, len(rows)))


def read_tree(mem, node, height, parent, index, out, stats):
    length = mem.read(node + 0x272, 2)
    require(1 <= length <= CAP, "node length %d" % length)
    if parent is not None:
        require(mem.read(node + 0x210, 8) == parent and mem.read(node + 0x270, 2) == index,
                "parent link of node %#x" % node)
        require(length >= 5, "non-root node below minimum")
    stats["nodes"] += 1
    for i in range(length + 1):
        if height:
            read_tree(mem, mem.read(node + 0x278 + 8 * i, 8), height - 1, node, i, out, stats)
        if i < length:
            out.append((mem.read(node + 0x218 + 8 * i, 8),
                        struct.unpack("<6Q", mem.bytes_at(node + VALUE * i, VALUE))))


def read_ledger(mem, at):
    """(kind, rows in stored order, shape): deque (capacity, head) or tree (height, nodes)."""
    w0, w1, w2, w3 = struct.unpack("<4Q", mem.bytes_at(at, 32))
    if w0 == I64_MIN:
        rows, stats = [], {"nodes": 0}
        if w1:
            read_tree(mem, w1, w2, None, 0, rows, stats)
        require(len(rows) == w3, "tree length word")
        return "tree", tuple(rows), (w2, stats["nodes"])
    rows = []
    for i in range(w3):
        data = struct.unpack("<7Q", mem.bytes_at(w1 + ROW * ((w2 + i) % w0), ROW))
        rows.append((data[0], data[1:]))
    return "deque", tuple(rows), (w0, w2)


def read_second(mem):
    """Second map at fee state +0x138 (deques only here): 56-byte rows of a 20-byte user key,
    4 bytes of padding and an inner deque of (u64 key, u64 amount) rows."""
    cap, ptr, head, count = struct.unpack("<4Q", mem.bytes_at(F + 0x138, 32))
    require(cap != I64_MIN, "second map stays a deque in these cases")
    out = []
    for i in range(count):
        row = ptr + ROW * ((head + i) % cap)
        user = mem.bytes_at(row, 20)
        icap, iptr, ihead, icount = struct.unpack("<4Q", mem.bytes_at(row + 24, 32))
        require(icap != I64_MIN, "inner map stays a deque in these cases")
        inner = tuple(struct.unpack("<2Q", mem.bytes_at(iptr + 16 * ((ihead + j) % icap), 16))
                      for j in range(icount))
        out.append((user.hex(), inner))
    return tuple(out)


# ---------------------------------------------------------------- run

class Run:
    def __init__(self, image, spec, patches=None):
        m = x.Machine(image, patches)
        self.m = m
        mem = m.memory
        mem.reset(USED)
        heap = Heap(mem)
        mem.put_bytes(F, bytes(0x200))
        mem.put_bytes(E, bytes(0x100))
        mem.put_bytes(USER, USER_KEY)
        mem.write(F + 0xE8, 8, 0x1111)
        mem.write(F + 0xF0, 8, 0x2222)
        mem.write(F + 0x88, 8, struct.unpack("<Q", struct.pack("<d", RATE))[0])
        mem.put_bytes(F + 0x138, struct.pack("<4Q", 0, 8, 0, 0))
        mem.write(E + 0xC4, 1, 1)                     # referred: the selector reads the ledger
        rows = spec["rows"]
        if spec["kind"] == "deque":
            put_deque(mem, heap, E + 0xA0, rows, spec["cap"], spec.get("head", 0))
        else:
            put_tree(mem, heap, E + 0xA0, rows, spec["leaves"])
        self.fixture_blocks = dict(heap.blocks)
        self.before = read_ledger(mem, E + 0xA0)
        self.heap_next = ALLOC_LOW
        self.allocs, self.frees = {}, []
        self.calls, self.reports = [], []
        mem.statics.update(got_values(image))
        for slot, mark, hook in ((MEMCPY_SLOT, MARK_COPY, self.on_copy), (MEMMOVE_SLOT, MARK_COPY, self.on_copy),
                                 (MEMSET_SLOT, MARK_SET, self.on_set), (ALLOC_SLOT, MARK_ALLOC, self.on_alloc),
                                 (DEALLOC_SLOT, MARK_DEALLOC, self.on_dealloc),
                                 (REALLOC_SLOT, MARK_REALLOC, self.on_realloc),
                                 (REPORT_SLOT, MARK_REPORT, self.on_report), (MEMCMP_SLOT, MARK_CMP, self.on_cmp)):
            mem.statics[slot] = mark
            m.slots[mark] = hook
        for slot in PANIC_SLOTS:
            mem.statics[slot] = MARK_PANIC + (slot & 0xFFF)
            m.slots[MARK_PANIC + (slot & 0xFFF)] = self.on_panic
        m.calls.update({MEMCPY: self.on_copy, MEMMOVE: self.on_copy, MEMSET: self.on_set,
                        HASH: self.on_hash, FIND: self.on_find, OR_DEFAULT: self.on_or_default,
                        GET: self.on_get})
        m.real = Everything(set(m.calls))

    # user map hooks (argument-checked)
    def on_hash(self, m):
        require((m.regs[x.RDI], m.regs[x.RSI]) == (0x1111, 0x2222), "hash keys are state +0xe8/+0xf0")
        require(m.memory.bytes_at(m.regs[x.RDX], 20) == USER_KEY, "hash of the user key")
        self.calls.append("hash")
        m.regs[x.RAX] = HASHVAL

    def on_find(self, m):
        require((m.regs[x.RDI], m.regs[x.RSI]) == (F + 0xC8, HASHVAL), "probe of state +0xc8")
        self.calls.append("find")
        m.regs[x.RAX] = BUCKET

    def on_or_default(self, m):
        at = m.regs[x.RDI]
        words = [m.memory.read(at + 8 * i, 8) for i in range(3)]
        require(words == [0, F + 0xB0, BUCKET], "occupied entry of the state +0xb0 map")
        self.calls.append("entry")
        m.regs[x.RAX] = E

    def on_get(self, m):
        require(m.regs[x.RDI] == F + 0xB0 and m.memory.bytes_at(m.regs[x.RSI], 20) == USER_KEY,
                "get of the user in the state +0xb0 map")
        self.calls.append("get")
        m.regs[x.RAX] = E

    def on_report(self, m):
        require(m.regs[x.RDI] == 0, "report kind 0")
        self.reports.append(m.regs[x.RSI])

    def on_panic(self, m):
        raise Panic("panic entry reached")

    def on_alloc(self, m):
        size = m.regs[x.RDI]
        require(0 < size < 0x100000, "alloc size %#x" % size)
        self.alloc(m, size)

    def alloc(self, m, size):
        at = (self.heap_next + 15) & -16
        self.heap_next = at + size
        require(self.heap_next <= ALLOC_HIGH, "allocator area")
        m.memory.put_bytes(at, bytes([0xA5]) * size)
        self.allocs[at] = size
        m.regs[x.RAX] = at

    def on_realloc(self, m):
        old, size = m.regs[x.RDI], m.regs[x.RSI]
        known = self.allocs.get(old, self.fixture_blocks.get(old))
        require(known is not None and 0 < size < 0x100000, "realloc of %#x to %#x" % (old, size))
        data = m.memory.bytes_at(old, min(known, size))
        self.alloc(m, size)
        m.memory.put_bytes(m.regs[x.RAX], data)
        self.frees.append(old)
        m.memory.put_bytes(old, bytes([0x5A]) * known)

    def on_dealloc(self, m):
        at, size = m.regs[x.RDI], m.regs[x.RSI]
        known = self.allocs.get(at, self.fixture_blocks.get(at))
        require(known is not None and size <= known, "dealloc of %#x size %#x" % (at, size))
        self.frees.append(at)
        m.memory.put_bytes(at, bytes([0x5A]) * size)

    def on_copy(self, m):
        dst, src, n = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        if n:
            m.memory.put_bytes(dst, m.memory.bytes_at(src, n))
        m.regs[x.RAX] = dst

    def on_cmp(self, m):
        a, b = (m.memory.bytes_at(m.regs[r], m.regs[x.RDX]) for r in (x.RDI, x.RSI))
        m.regs[x.RAX] = (a > b) - (a < b) & 0xFFFFFFFF

    def on_set(self, m):
        dst, byte, n = m.regs[x.RDI], m.regs[x.RSI] & 0xFF, m.regs[x.RDX]
        if n:
            m.memory.put_bytes(dst, bytes([byte]) * n)
        m.regs[x.RAX] = dst

    def run(self, ops):
        m = self.m
        per_op = []
        for op, key, amount in ops:
            start = len(self.reports), len(self.calls)
            m.run(EXTRA if op == "x" else CREDIT, {x.RDI: F, x.RSI: USER, x.RDX: key, x.RCX: amount})
            per_op.append((tuple(self.calls[start[1]:]), tuple(self.reports[start[0]:])))
        ledger = read_ledger(m.memory, E + 0xA0)
        second = read_second(m.memory)
        start = len(self.reports)
        m.run(SELECT, {x.RDI: F, x.RSI: USER})
        discount = struct.unpack("<d", struct.pack("<Q", m.xmm[0] & U64))[0]
        return {"before": self.before, "after": ledger, "second": second, "ops": tuple(per_op),
                "discount": discount, "select_reports": tuple(self.reports[start:])}


# ---------------------------------------------------------------- cases

def rows_of(keys, cum=None, credit=None):
    out = []
    for i, k in enumerate(keys):
        w0 = cum[i] if cum is not None else 1_000 * (i + 1)
        w1 = credit[i] if credit is not None else 7 * (i + 1)
        out.append((k, (w0, w1) + tuple(filler(k, w) for w in range(2, 6))))
    return out


def deque(keys, cap, head=0, cum=None, credit=None):
    return {"kind": "deque", "rows": rows_of(keys, cum, credit), "cap": cap, "head": head}


def tree(keys, leaves, cum=None):
    return {"kind": "tree", "rows": rows_of(keys, cum), "leaves": leaves}


EMPTY = deque([], 0)
EVEN = lambda n: [2 * i for i in range(n)]     # noqa: E731
CUT = (0x9502F8 + 1) * 256 - 1                    # largest sum that keeps the discount
SHUFFLED = list(range(1, 71))
random.Random(3913).shuffle(SHUFFLED)

CASES = [
    ("extra empty zero amount", EMPTY, [("x", 7, 0)]),
    ("credit empty zero amount", EMPTY, [("c", 7, 0)]),
    ("extra empty", EMPTY, [("x", 7, 1_000)]),
    ("credit empty", EMPTY, [("c", 7, 1_000)]),
    ("credit two keys", EMPTY, [("c", 7, 1_000), ("c", 9, 30), ("c", 7, 5)]),
    ("extra deque present", deque([3, 7, 11], 8, 6), [("x", 7, 500)]),
    ("extra deque middle absent", deque([3, 11, 20], 8, 6), [("x", 7, 500)]),
    ("extra deque full", deque([3, 11, 20, 30], 4, 2), [("x", 7, 500)]),
    ("extra deque 63 absent", deque(EVEN(63), 64, 10), [("x", 51, 500)]),
    ("extra deque 64 present", deque(EVEN(64), 64, 10), [("x", 50, 500)]),
    ("extra deque 64 absent", deque(EVEN(64), 64, 10), [("x", 51, 500)]),
    ("credit deque 64 absent", deque(EVEN(64), 64, 10), [("c", 51, 500)]),
    ("extra tree 40 present", tree(EVEN(40), [9, 9, 9, 10]), [("x", 50, 500)]),
    ("extra tree 40 absent", tree(EVEN(40), [9, 9, 9, 10]), [("x", 51, 500)]),
    ("extra tree 40 absent full leaf", tree(EVEN(40), [8, 7, 11, 11]), [("x", 51, 500)]),
    ("extra tree 32 present", tree(EVEN(32), [7, 7, 7, 8]), [("x", 50, 500)]),
    ("extra tree 31 present", tree(EVEN(31), [7, 7, 7, 7]), [("x", 50, 500)]),
    ("extra tree 31 absent", tree(EVEN(31), [7, 7, 7, 7]), [("x", 51, 500)]),
    ("credit tree 31 present", tree(EVEN(31), [7, 7, 7, 7]), [("c", 50, 500)]),
    ("extra unsigned key order", deque([0, 5, 1 << 63, U64], 8, 1), [("x", (1 << 63) + 1, 9)]),
    ("extra saturates", deque([3, 7], 4, 0, cum=[5, U64 - 10]), [("x", 7, 100)]),
    ("credit saturates", deque([3, 7], 4, 0, credit=[5, U64 - 10]), [("c", 7, 100)]),
    ("discount kept at cutoff", deque([1, 2, 3], 4, 0, cum=[CUT - 2_000_007, 1_000_000, 1_000_000]),
     [("x", 2, 7)]),
    ("discount lost above cutoff", deque([1, 2, 3], 4, 0, cum=[CUT - 2_000_007, 1_000_000, 1_000_000]),
     [("x", 2, 8)]),
    ("word 1 not in the sum", deque([1, 2, 3], 4, 0, cum=[10, 20, 30]), [("c", 2, CUT + 1)]),
    ("seventy keys from empty", EMPTY, [("x", k, 1_000 * k) for k in SHUFFLED]),
    ("seventy keys past the cutoff", EMPTY, [("x", k, 40_000_000 * k) for k in SHUFFLED]),
]


def run_all(image, patches=None):
    rows, seen = {}, set()
    for label, spec, ops in CASES:
        run = Run(image, spec, patches)
        try:
            rows[label] = run.run(ops)
        except (x.Halt, ValueError, x.EvidenceError, Panic) as error:
            rows[label] = ("stopped", type(error).__name__, str(error))
        seen |= run.m.seen
    return rows, seen


# ---------------------------------------------------------------- model and checks

def model(spec, ops):
    """Independent expectation: the kind policy of the entry (a tree under 32 rows becomes a
    deque; a deque that lacks the key and holds 64 or more rows becomes a tree), the cell
    created zeroed, saturating adds with one report each, 0x3c1a250 doing nothing for 0."""
    kind = spec["kind"]
    table = {k: list(w) for k, w in spec["rows"]}
    second = {}
    per_op = []
    for op, key, amount in ops:
        if op == "c" and amount == 0:
            per_op.append(((), ()))
            continue
        if kind == "tree" and len(table) < 32:
            kind = "deque"
        if kind == "deque" and key not in table and len(table) >= 64:
            kind = "tree"
        cell = table.setdefault(key, [0] * 6)
        word = 0 if op == "x" else 1
        reports = []
        total = cell[word] + amount
        if total > U64:
            reports.append(LOC_EXTRA if op == "x" else LOC_CREDIT)
        cell[word] = min(total, U64)
        if op == "c":
            total = second.get(key, 0) + amount
            if total > U64:
                reports.append(LOC_CREDIT)
            second[key] = min(total, U64)
        per_op.append((("hash", "find", "entry"), tuple(reports)))
    rows = tuple((k, tuple(table[k])) for k in sorted(table))
    total, select_reports = 0, []
    for k, w in rows:
        if total + w[0] > U64:
            select_reports.append(LOC_SUM)
        total = min(total + w[0], U64)
    discount = RATE if total >> 8 <= 0x9502F8 else 0.0
    second_rows = ((USER_KEY.hex(), tuple(sorted(second.items()))),) if second else ()
    return kind, rows, second_rows, tuple(per_op), discount, tuple(select_reports)


def check_rows(rows):
    for label, spec, ops in CASES:
        row = rows[label]
        require(not isinstance(row, tuple), "%s: %r" % (label, row))
        kind, want, second, per_op, discount, select_reports = model(spec, ops)
        got_kind, got_rows, _ = row["after"]
        require(got_kind == kind, label + ": kind %s, model %s" % (got_kind, kind))
        require(got_rows == want, label + ": ledger rows differ from the model")
        require(row["second"] == second, label + ": second map %r" % (row["second"],))
        require(row["ops"] == per_op, label + ": calls/reports %r" % (row["ops"],))
        require(row["discount"] == discount, label + ": discount %r" % row["discount"])
        require(row["select_reports"] == select_reports, label + ": selector reports")


CONTROLS = [
    (0x3CD7AD2, 0x20, 0x1F, "entry: tree kept at 31 rows"),
    (0x3CD7C0F, 0x3F, 0x40, "entry: deque kept at 64 rows"),
    (0x3F14BEF, 0xC9, 0xC8, "new cell not zeroed"),
    (0x3C1A254, 0x84, 0x85, "0x3c1a250: zero test inverted"),
    (0x3C1A4D2, 0x72, 0x73, "0x3c1a3f0: carry test inverted"),
    (0x3C1A33C, 0x01, 0x29, "0x3c1a250: word 1 add becomes a subtract"),
    (0x3C1A4AD, 0xA0, 0xA8, "0x3c1a3f0: ledger pointer +0xa8"),
]

FDES = {EXTRA: 0x3C1A50B, CREDIT: 0x3C1A3EB, SELECT: 0x3C17590, 0x3CD7AA0: 0x3CD7E79,
        0x3F14BC0: 0x3F14CC9, 0x3CD5840: 0x3CD5C18, 0x3F171D0: 0x3F1731C, 0x3CD0DA0: 0x3CD1183,
        0x3F14F20: 0x3F14FEE, 0x37C6220: 0x37C6448}

FACTS = [
    (0x3C1A4A5, "e8a6d7af00", "0x3c1a3f0: callq 0x4717c50 (Entry::or_default of the user)"),
    (0x3C1A4AA, "488db0a0000000", "leaq 0xa0(%rax),%rsi: the ledger at user value +0xa0"),
    (0x3C1A4B9, "4c89f2", "movq %r14,%rdx: the caller's key (third argument) by value"),
    (0x3C1A4BC, "e8dfd50b00", "callq 0x3cd7aa0: ledger entry"),
    (0x3C1A4C9, "4c8b30", "movq (%rax),%r14: word 0 of the cell"),
    (0x3C1A253, "0f8444010000", "0x3c1a250: je to the return when the amount is 0"),
    (0x3C1A315, "488db0a0000000", "leaq 0xa0(%rax),%rsi (0x3c1a250)"),
    (0x3C1A334, "4c8b6808", "movq 0x8(%rax),%r13: word 1 of the cell"),
    (0x3C1A344, "4981c438010000", "addq $0x138,%r12: the second map"),
    (0x3CD7AC9, "48f7d9", "negq %rcx: i64::MIN marks a tree"),
    (0x3CD7ACF, "4883f820", "cmpq $0x20,%rax: a tree under 32 rows is collected"),
    (0x3CD7C0B, "49837f183f", "cmpq $0x3f,0x18(%r15): an absent key with 64 rows converts"),
    (0x3CD7D85, "4c3bb4ce20020000", "cmpq 0x220(%rsi,%rcx,8),%r14: u64 keys at +0x218"),
    (0x3CD7D8D, "410f97c1", "seta %r9b: unsigned key order"),
    (0x3F14BED, "0f57c9", "xorps %xmm1,%xmm1: a new cell is zero"),
    (0x3F14C8F, "486bcb38", "imulq $0x38: 56-byte deque rows"),
    (0x3F14C96, "4883c008", "addq $8: the value follows the 8-byte key"),
]


def static_facts(image):
    for start, end in FDES.items():
        require(image.exact_fde(start) == (start, end), "FDE %#x" % start)
    for va, hexbytes, text in FACTS:
        data = bytes.fromhex(hexbytes)
        require(raw(image, va, len(data)) == data, "bytes at %#x (%s): %s" % (va, text, raw(image, va, len(data)).hex()))
    return len(FDES), len(FACTS)


def direct_callers(image, target):
    """Every e8 call in .text whose destination is target (byte scan, so possibly overcounted)."""
    text = image.named[".text"]
    blob = raw(image, text["address"], text["size"])
    out = []
    at = blob.find(b"\xe8")
    while at >= 0:
        if at + 5 <= len(blob):
            dest = text["address"] + at + 5 + struct.unpack_from("<i", blob, at + 1)[0]
            if dest == target:
                out.append(text["address"] + at)
        at = blob.find(b"\xe8", at + 1)
    return out


def fmt_rows(rows, words=(0, 1)):
    parts = []
    for k, w in rows:
        if any(not 0 <= i < len(w) for i in words):
            raise ValueError("word index out of row")
        parts.append("%d:%s" % (k, ":".join(str(w[i]) for i in words)))
    return ",".join(parts) or "-"


def tsv(rows):
    lines = ["# RE-004-i3913-referral-ledger-writers: interpreted cases of 0x3c1a3f0 (x) and 0x3c1a250 (c)",
             "# then 0x3c17390 on the same ledger (state +0x88 = %r, referred)" % RATE,
             "# label, ops (op:key:amount), kind before, rows before (key:word0:word1), kind after, rows after,"
             " shape after (deque capacity/head; tree height/nodes), second map (key:amount), op reports"
             " (Location per op, '/' separated), selector discount, selector reports"]
    for label, spec, ops in CASES:
        row = rows[label]
        kb, rb, _ = row["before"]
        ka, ra, sa = row["after"]
        second = ";".join(",".join("%d:%d" % kv for kv in inner) for _, inner in row["second"]) or "-"
        op_reports = "/".join(",".join("%#x" % r for r in rep) or "-" for _, rep in row["ops"])
        lines.append("\t".join([label, ",".join("%s:%d:%d" % o for o in ops), kb, fmt_rows(rb), ka, fmt_rows(ra),
                                "%d/%d" % sa, second, op_reports, repr(row["discount"]),
                                ",".join("%#x" % r for r in row["select_reports"]) or "-"]))
    return "\n".join(lines) + "\n"


def key(rows):
    return repr(sorted((k, v if isinstance(v, tuple) else sorted(v.items())) for k, v in rows.items()))


def check(write=False):
    image = x.load_image(x.BINARY, SHA)
    fdes, facts = static_facts(image)
    callers = {"%#x" % t: ["%#x" % c for c in direct_callers(image, t)] for t in (EXTRA, CREDIT, 0x3CD7AA0)}
    require(callers["%#x" % EXTRA] == ["0x4489b71"], "0x3c1a3f0 has the one caller 0x44896f0")
    rows, seen = run_all(image)
    check_rows(rows)
    base = key(rows)
    detected = []
    for address, original, replacement, label in CONTROLS:
        require(raw(image, address, 1)[0] == original, "control byte %#x" % address)
        mutated, _ = run_all(image, {address: replacement})
        require(key(mutated) != base, "control not detected: " + label)
        detected.append(label)
    text = tsv(rows)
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
        "direct_callers": callers,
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
