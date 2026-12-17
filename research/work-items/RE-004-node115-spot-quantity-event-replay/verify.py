#!/usr/bin/env python3
"""RE-004 #3908: machine replay of node #115 spot quantity routing and the batch clock.

Reads the pinned ELF as data and interprets its instructions with tools/x86_115.py. The
captured binary is never executed.

* Event body 0x2d301b0 runs from its entry. The descriptor helpers 0x2dba200/0x2423d30,
  the key text producers (slot 0x64e80f0, call 0x25f77a0), the overflow diagnostic (slot
  0x64e4ea8), the continuation 0x2d30eb0 and the converter 0x2a81550 are recording stubs.
  The VecDeque search 0x24cd630 runs from its own bytes. Each case lays out a ring
  (including the physical split) or a B-tree of 104-byte values, an event and 648-byte rows.
* Clock block [0x2d36d3d, 0x2d36ddf) of 0x2d36860 runs from its own bytes.

Results are compared with an independent Python reading and written as vectors that the
Rust test src/node115-spot-scalar-conversions/tests/event_vectors.rs replays through
SideTwoStore::event_quantities and indexed::batch_output. Byte patches and model mutants
are negative controls: each must change at least one vector.
"""
import argparse
import hashlib
import json
from pathlib import Path
import random
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TESTS = ROOT / "src/node115-spot-scalar-conversions/tests"
EVENT_TSV, CLOCK_TSV = TESTS / "event_vectors.tsv", TESTS / "clock_vectors.tsv"
RECORDS = HERE / "records.json"

EVENT, SEARCH, PREP, DESCRIBE, AFTER, KEY_TEXT, CONVERT, PRODUCER = (
    0x2d301b0, 0x24cd630, 0x2dba200, 0x2423d30, 0x2d30eb0, 0x25f77a0, 0x2a81550, 0x2d36860)
FDE = {EVENT: 0x2d3082e, SEARCH: 0x24cd74b, PREP: 0x2dba5d8, DESCRIBE: 0x2423e7c,
       AFTER: 0x2d3152e, KEY_TEXT: 0x25f79ea, CONVERT: 0x2a81a68, PRODUCER: 0x2d3764c}
FMT_SLOT, DIAG_SLOT, PANIC_SLOT = 0x64e80f0, 0x64e4ea8, 0x64df6a0
SLOTS = {FMT_SLOT: 0x41c9b70, DIAG_SLOT: 0x4524e40, PANIC_SLOT: 0x1680c30}
FORMAT, DIAG, PANIC = SLOTS[FMT_SLOT], SLOTS[DIAG_SLOT], SLOTS[PANIC_SLOT]
# Diagnostic Location arguments: running sums (multi-row) and the two destination stores.
LOC_SUM_A, LOC_SUM_F, LOC_DST_A, LOC_DST_F = 0x642d228, 0x642d3e0, 0x64374f8, 0x6432f40
CLOCK_START, CLOCK_END = 0x2d36d3d, 0x2d36ddf
CALLS = [(0x2d301ee, PREP), (0x2d301f6, DESCRIBE), (0x2d3027f, SEARCH), (0x2d3042c, AFTER),
         (0x2d30443, KEY_TEXT), (0x2d30479, CONVERT)]
ANCHORS = [
    (0x2d30216, "0fb795da040000"),  # movzx edx,WORD PTR [rbp+0x4da] | tree node len
    (0x2d3021d, "486bfa68"),  # imul rdi,rdx,0x68 | value stride 104
    (0x2d3026d, "488baccde0040000"),  # mov rbp,[rbp+rcx*8+0x4e0] | child edge
    (0x2d302a2, "480f43c8"),  # cmovae rcx,rax | ring wrap
    (0x2d302ad, "486bca70"),  # imul rcx,rdx,0x70 | ring entry stride 112
    (0x2d302b5, "4883c508"),  # add rbp,0x8 | value after the key
    (0x2d302be, "3dc8000000"),  # cmp eax,0xc8 | tag 200
    (0x2d302d3, "498b4508"),  # mov rax,[r13+0x8] | event word
    (0x2d302e1, "b802000000"),  # mov eax,0x2 | nonnegative index
    (0x2d302e6, "480f48c1"),  # cmovs rax,rcx | sign-flipped word
    (0x2d302ea, "b9f902fc07"),  # mov ecx,0x7fc02f9 | mask
    (0x2d302ef, "480fa3c1"),  # bt rcx,rax | 64-bit register BT
    (0x2d302f3, "0f8320010000"),  # jae 0x2d30419 | clear bit -> continuation
    (0x2d3038f, "3da2010000"),  # cmp eax,0x1a2 | tag 418
    (0x2d303a4, "498b4518"),  # mov rax,[r13+0x18] | row count
    (0x2d303ad, "498b4d10"),  # mov rcx,[r13+0x10] | row pointer
    (0x2d303b1, "4c8ba160020000"),  # mov r12,[rcx+0x260] | row +608
    (0x2d303b8, "4c8bb168020000"),  # mov r14,[rcx+0x268] | row +616
    (0x2d303cf, "4939dd"),  # cmp r13,rbx
    (0x2d303d2, "7709"),  # ja zero | amount above fixed
    (0x2d303d4, "498d45ff"),  # lea rax,[r13-0x1]
    (0x2d303db, "7205"),  # jb keep | nonzero amount
    (0x2d303e2, "4c8b7530"),  # mov r14,[rbp+0x30] | value +48
    (0x2d303f6, "4c8b7538"),  # mov r14,[rbp+0x38] | value +56
    (0x2d30640, "4869c088020000"),  # imul rax,rax,0x288 | row stride 648
    (0x2d30647, "488b9158020000"),  # mov rdx,[rcx+0x258] | first row +600
    (0x2d30660, "4a8bbc39e0040000"),  # mov rdi,[rcx+r15+0x4e0] | next row +600
    (0x2d30688, "4839d7"),  # cmp rdi,rdx | key comparison after both sums
    (0x2d3068b, "0f854cfdffff"),  # jne zero
    (0x2d30770, "48c7c0ffffffff"),  # mov rax,-1 | saturation
    (0x2d30777, "490f43c6"),  # cmovae rax,r14
    (0x2d3046a, "498d9590000000"),  # lea rdx,[r13+0x90] | converter metadata
    (0x2d30476, "4889ee"),  # mov rsi,rbp | converter input = selected value
    (0x2d36a3c, "418b4560"),  # mov eax,[r13+0x60] | packed date
    (0x2d36a40, "8944240c"),  # mov [rsp+0xc],eax
    (0x2d36a44, "418b4564"),  # mov eax,[r13+0x64] | seconds, zero-extended
    (0x2d36a48, "4889442420"),  # mov [rsp+0x20],rax
    (0x2d36a4d, "418b5d68"),  # mov ebx,[r13+0x68] | nanoseconds
    (0x2d36ddb, "480f4ff2"),  # cmovg rsi,rdx | clamp at zero
]
# Byte patches, each expected to change some native outcome.
PATCHES = {
    "mask bit 0 cleared": {0x2d302eb: 0xf8},
    "cmovs -> cmovns": {0x2d302e8: 0x49},
    "ja -> jae (amount == fixed)": {0x2d303d2: 0x73},
    "row key jne -> je": {0x2d3068c: 0x84},
    "ring cmovae -> cmovb": {0x2d302a4: 0x42},
    "destination saturation cmovae -> cmovb": {0x2d30779: 0x42},
}
CLOCK_PATCHES = {"cmovg -> cmovne": {0x2d36ddd: 0x45}, "sar 0xd -> sar 0xc": {0x2d36d45: 0x0c}}

MAX = (1 << 64) - 1
SIGN = 1 << 63
MASK_BITS = 0x7fc02f9
VALUE, ENTRY, ROW = 104, 112, 648
LEAF, INTERNAL, CAPACITY = 0x4e0, 0x540, 11
H = x.HEAP_BASE
DESC, ARG1, ARG2, EVT, CTX, OUTV = H, H + 0x100, H + 0x200, H + 0x300, H + 0x400, H + 0x600
ROWS, RING, TREE = H + 0x1000, H + 0x3000, H + 0x4000
USED = 0x20000


def require(condition, message):
    if not condition:
        raise SystemExit("verify: " + message)


def blob_at(image, va, size):
    off = image.offset(va)
    return bytes(image.blob[off:off + size])


def pattern(index):
    """Value bytes of logical entry `index`; +0 (pair 0), +48 and +56 are overwritten."""
    return bytearray((0x11 * (index + 1) + 3 * j) & 0xFF for j in range(VALUE))


def value_bytes(index, w48, w56):
    raw = pattern(index)
    raw[0:8] = bytes(8)
    raw[48:56] = w48.to_bytes(8, "little")
    raw[56:64] = w56.to_bytes(8, "little")
    return bytes(raw)


# ------------------------------------------------------------------ static checks

def static_checks(image):
    facts = {}
    for start, end in FDE.items():
        require(image.exact_fde(start) == (start, end), "FDE %#x" % start)
    facts["fde"] = {hex(s): [hex(e), e - s, hashlib.sha256(blob_at(image, s, e - s)).hexdigest()]
                    for s, e in FDE.items()}
    rel = image.relative()
    for slot, target in SLOTS.items():
        require(rel.get(slot) == target, "slot %#x" % slot)
    facts["slots"] = {hex(s): hex(t) for s, t in SLOTS.items()}
    for va, dest in CALLS:
        require(blob_at(image, va, 1) == b"\xe8", "call opcode %#x" % va)
        require(va + 5 + struct.unpack("<i", blob_at(image, va + 1, 4))[0] == dest, "call %#x" % va)
    facts["calls"] = {hex(v): hex(d) for v, d in CALLS}
    for va, want in ANCHORS:
        require(blob_at(image, va, len(want) // 2).hex() == want, "anchor %#x" % va)
    facts["anchors"] = len(ANCHORS)
    facts["diagnostic_locations"] = {hex(v): list(image.location(v, rel))
                                     for v in (LOC_SUM_A, LOC_SUM_F, LOC_DST_A, LOC_DST_F)}
    for patches in list(PATCHES.values()) + list(CLOCK_PATCHES.values()):
        for va in patches:
            require(image.fde(va)[0] in (EVENT, PRODUCER), "patch outside the replayed bodies")
    # No instruction on the straight path from the clock loads to the block names RBX as a
    # destination; the one call there (0x2d36a84) is ABI callee-saved for RBX.
    va, writes = 0x2d36a51, []
    while va < 0x2d36b2d:
        row = x.decode(lambda a, n: blob_at(image, a, n), va)
        if row.a is not None and row.a[0] in ("r", "h") and row.a[1] == x.RBX and row.op not in (
                "cmp", "test", "push", "bt", "btr"):
            writes.append(hex(va))
        va = row.next
    require(not writes, "RBX written before the clock block: %s" % writes)
    facts["rbx_preserved_range"] = ["0x2d36a51", "0x2d36b2d"]
    return facts


# ------------------------------------------------------------------ independent reading

def spec_event(case, mut=frozenset()):
    """Route and the selected entry's post words; mut names model mutants for controls."""
    keys = case["keys"]
    if case["lookup"] not in keys:
        return "missing", None, None, None, 0
    sel = keys.index(case["lookup"])
    w48, w56 = case["w48"][sel], case["w56"][sel]
    tag = case["tag"]
    if tag == 418:
        amount = fixed = diag = 0
        rows = case["rows"]
        for i, (key, a, f) in enumerate(rows):
            if "wrapping" in mut:
                amount, fixed = (amount + a) & MAX, (fixed + f) & MAX
            else:
                diag += (i > 0 and amount + a > MAX) + (i > 0 and fixed + f > MAX)
                amount, fixed = min(amount + a, MAX), min(fixed + f, MAX)
            if key != rows[0][0] and "ignore_key" not in mut:
                amount = fixed = 0
                break
            if "per_row" in mut and not 0 < a <= f:
                amount = fixed = 0
                break
        keep = 0 < amount <= fixed if "inclusive" not in mut else 0 < amount < fixed
        if not keep:
            amount = fixed = 0
        diag += (w48 + amount > MAX) + (w56 + fixed > MAX)
        return "accumulate", sel, min(w48 + amount, MAX), min(w56 + fixed, MAX), diag
    if tag == 200:
        word = case["word"]
        if "no_sign" in mut:
            index = word
        else:
            index = word ^ SIGN if word >> 63 else 2
        bit = index & (31 if "bt32" in mut else 63)
        if not MASK_BITS >> bit & 1:
            return "bypass", sel, w48, w56, 0
    return "convert", sel, w48, w56, 0


# ------------------------------------------------------------------ interpreter

class Reached(Exception):
    def __init__(self, kind, regs):
        super().__init__(kind)
        self.kind = kind
        self.regs = list(regs)


def machine(image, patches=None):
    m = x.Machine(image, patches)
    for slot, target in SLOTS.items():
        m.memory.statics[slot] = target
    m.real = frozenset([SEARCH])
    return m


def lay_store(mem, case, rng_layout):
    keys, n = case["keys"], len(case["keys"])
    addresses = []
    if case["store"] == "ring":
        cap, head = case["layout"]
        for i in range(n):
            at = RING + ((head + i) % cap) * ENTRY
            mem.write(at, 8, keys[i])
            mem.put_bytes(at + 8, value_bytes(i, case["w48"][i], case["w56"][i]))
            addresses.append(at + 8)
        mem.write(DESC, 8, cap)
        mem.write(DESC + 8, 8, RING if cap else 8)
        mem.write(DESC + 16, 8, head)
        mem.write(DESC + 24, 8, n)
        return addresses
    height, shape = case["layout"]
    mem.write(DESC, 8, SIGN)
    mem.write(DESC + 16, 8, height)
    mem.write(DESC + 24, 8, n)
    if shape is None:
        mem.write(DESC + 8, 8, 0)
        return addresses
    nodes = [TREE]
    addresses.extend([None] * n)
    counter = iter(range(n))

    def build(node_shape, at, level):
        children = node_shape[1] if level else None
        count = node_shape[0]
        mem.write(at + 0x4da, 2, count)
        mem.write(at, 8, rng_layout.getrandbits(64))
        for slot in range(count + 1):
            if level:
                child = TREE + len(nodes) * INTERNAL
                nodes.append(child)
                mem.write(at + 0x4e0 + 8 * slot, 8, child)
                mem.write(child + 0x4d8, 2, slot)
                build(children[slot], child, level - 1)
            if slot < count:
                i = next(counter)
                mem.write(at + 8 + 8 * slot, 8, keys[i])
                val = at + 0x60 + VALUE * slot
                mem.put_bytes(val, value_bytes(i, case["w48"][i], case["w56"][i]))
                addresses[i] = val

    mem.write(DESC + 8, 8, TREE)
    build(shape, TREE, height)
    require(next(counter, None) is None, "tree shape count")
    return addresses


def interpret(m, case, rng_layout):
    mem = m.memory
    mem.reset(USED)
    addresses = lay_store(mem, case, rng_layout)
    mem.write(EVT, 2, case["tag"])
    mem.write(EVT + 8, 8, case["word"])
    mem.write(EVT + 16, 8, ROWS if case["rows"] else 8)
    mem.write(EVT + 24, 8, len(case["rows"]))
    for i, (key, a, f) in enumerate(case["rows"]):
        base = ROWS + i * ROW
        mem.put_bytes(base, bytes((i * 7 + j) & 0xFF for j in range(ROW)))
        mem.write(base + 600, 8, key)
        mem.write(base + 608, 8, a)
        mem.write(base + 616, 8, f)
    diag = []

    def describe(mm):
        require(mm.regs[x.RDI] == mm.regs[x.RSP] + 8 + 0xe0, "descriptor argument")
        mm.regs[x.RAX] = DESC

    def prep(mm):
        require(mm.regs[x.RSI] == ARG1 + 0x18 and mm.regs[x.RDX] == ARG2, "prep arguments")

    def key_text(mm):
        require(mm.regs[x.RSI] == EVT and mm.regs[x.RDX] & 0xFFFFFFFF == 0, "key text arguments")
        out = mm.regs[x.RDI]
        mem.write(out, 8, 0)
        mem.write(out + 8, 8, 1)
        mem.write(out + 16, 8, 0)

    def fmt(mm):
        require(mm.regs[x.RDI] == EVT + 8, "format argument")
        mm.regs[x.RAX] = 0

    def diagnostic(mm):
        require(mm.regs[x.RDI] & 0xFF == 0, "diagnostic kind")
        diag.append(mm.regs[x.RSI])

    def panic(mm):
        raise x.Panicked("unwrap")

    def after(mm):
        r = mm.regs
        require((r[x.RDI], r[x.RSI], r[x.RDX], r[x.RCX], r[x.R8]) ==
                (ARG1, ARG2, case["lookup"], CTX, OUTV), "continuation arguments")
        raise Reached("after", r)

    def convert(mm):
        require(mm.regs[x.RDX] == CTX + 0x90, "converter metadata")
        raise Reached("convert", mm.regs)

    m.calls = {PREP: prep, DESCRIBE: describe, KEY_TEXT: key_text, AFTER: after, CONVERT: convert}
    m.slots = {FORMAT: fmt, DIAG: diagnostic, PANIC: panic}
    args = {x.RDI: ARG1, x.RSI: ARG2, x.RDX: case["lookup"], x.RCX: EVT, x.R8: CTX, x.R9: OUTV}
    try:
        m.run(EVENT, args)
        kind, regs = "missing", None
    except Reached as stop:
        kind, regs = stop.kind, stop.regs
    if kind == "missing":
        sel = None
    else:
        target = regs[x.RSI] if kind == "convert" else None
        if kind == "after":
            kind = "accumulate" if case["tag"] == 418 else "bypass"
            require(case["tag"] in (200, 418), "continuation for tag %d" % case["tag"])
        sel = case["keys"].index(case["lookup"])
        if target is not None:
            require(target == addresses[sel], "converter input is not the selected value")
    # Every entry other than the selected one must be unchanged.
    post = []
    for i, at in enumerate(addresses):
        raw = mem.bytes_at(at, VALUE)
        expected = value_bytes(i, case["w48"][i], case["w56"][i])
        if i != sel:
            require(raw == expected, "unselected entry changed")
        else:
            require(raw[:48] + raw[64:] == expected[:48] + expected[64:], "selected bytes outside +48..+64")
        post.append((int.from_bytes(raw[48:56], "little"), int.from_bytes(raw[56:64], "little")))
    words = post[sel] if sel is not None else (None, None)
    return kind, sel, words[0], words[1], diag


# ------------------------------------------------------------------ case generation

INTERESTING = [0, 1, 2, 3, 7, 100, 1 << 32, SIGN - 1, SIGN, SIGN + 1, MAX - 2, MAX - 1, MAX]


def word64(rng):
    roll = rng.random()
    if roll < 0.3:
        return rng.choice(INTERESTING)
    if roll < 0.5:
        return MAX - rng.randrange(1 << 20)
    if roll < 0.7:
        return rng.randrange(1, 1 << 20)
    return rng.getrandbits(64)


def tree_shape(rng, height):
    if height == 0:
        return (rng.randint(1, CAPACITY),)
    count = rng.randint(1, 3)
    return (count, [tree_shape(rng, height - 1) for _ in range(count + 1)])


def shape_size(shape, height):
    if height == 0:
        return shape[0]
    return shape[0] + sum(shape_size(c, height - 1) for c in shape[1])


def other_words(index):
    """Words of entries that the lookup does not select."""
    return (0x4848 << 48) | index, (0x5656 << 48) | index


def make_case(rng, store):
    if store == "ring":
        n = rng.choice([0, 1, 2, 3, 5, 8, 13, 16])
        cap = n + rng.choice([0, 0, 1, 3]) if n or rng.random() < 0.5 else 0
        head = rng.randrange(cap) if cap else 0
        layout = (cap, head)
    else:
        height = rng.choice([0, 0, 1, 1, 2])
        if height == 0 and rng.random() < 0.15:
            shape = None if rng.random() < 0.5 else (0,)
        else:
            shape = tree_shape(rng, height)
        n = shape_size(shape, height) if shape is not None else 0
        layout = (height, shape)
    # Keys form an increasing progression; ranges above 2^63 exercise unsigned comparison.
    stride = rng.choice([1, 2, 3, 1000, 1 << 40, rng.randrange(1, MAX // max(n, 1) + 1)])
    span = stride * max(n - 1, 0)
    start = rng.choice([0, 1, SIGN - span // 2, MAX - span, rng.randrange(MAX - span + 1)])
    start = max(0, min(start, MAX - span))
    progression = (start, stride, n)
    keys = [start + stride * i for i in range(n)]
    roll = rng.random()
    if keys and roll < 0.75:
        lookup = rng.choice(keys)
    elif keys and roll < 0.85 and stride > 1:
        lookup = rng.choice(keys) + rng.randrange(1, stride)
        lookup = lookup if lookup <= MAX else 0
    elif roll < 0.92:
        lookup = rng.choice([0, 1, SIGN - 1, SIGN, MAX, start - 1 if start else MAX, start + span + 1 if start + span < MAX else 0])
    else:
        lookup = rng.getrandbits(64)
    w48 = [other_words(i)[0] for i in range(n)]
    w56 = [other_words(i)[1] for i in range(n)]
    if lookup in keys:
        sel = keys.index(lookup)
        w48[sel], w56[sel] = word64(rng), word64(rng)
    roll = rng.random()
    if roll < 0.35:
        tag = 200
    elif roll < 0.8:
        tag = 418
    else:
        tag = rng.choice([0, 1, 4, 199, 201, 417, 419, 0x1a3, 0xc8 | 0x100, 0xffff, rng.randrange(1 << 16)])
    roll = rng.random()
    if roll < 0.45:
        word = SIGN | rng.randrange(64) | (rng.randrange(4) << 6 if rng.random() < 0.3 else 0)
    elif roll < 0.6:
        word = SIGN | rng.getrandbits(63)
    else:
        word = word64(rng) & (MAX if rng.random() < 0.3 else SIGN - 1)
    rows = []
    if tag == 418 or rng.random() < 0.2:
        count = rng.choice([0, 1, 1, 2, 2, 3, 4, 8])
        first = rng.getrandbits(64) if rng.random() < 0.5 else rng.randrange(4)
        for i in range(count):
            key = first if i == 0 or rng.random() < 0.85 else first ^ (1 << rng.randrange(64))
            a = word64(rng)
            f = a + rng.choice([0, 0, 1, 5, 1 << 40]) if rng.random() < 0.6 else word64(rng)
            rows.append((key, a, min(f, MAX)))
    return {"store": store, "layout": layout, "keys": keys, "progression": progression, "w48": w48,
            "w56": w56, "lookup": lookup, "tag": tag, "word": word, "rows": rows}


# ------------------------------------------------------------------ clock

def clock_spec(packed, seconds, nanos, mut=frozenset()):
    signed = packed - (1 << 32) if packed >> 31 else packed
    year = (packed if "unsigned_year" in mut else signed) >> 13
    prior = year - 1
    ordinal = (packed >> 4) & 511
    if "signed_seconds" in mut and seconds >> 31:
        seconds -= 1 << 32
    days = prior * 365 + prior // 4 - prior // 100 + prior // 400 + ordinal - 719163
    ms = (days * 86400 + seconds) * 1000 + (round(nanos / 1e6) if "round_nanos" in mut else nanos // 1000000)
    return ms if "no_clamp" in mut else max(ms, 0)


def clock_native(m, packed, seconds, nanos):
    m.memory.reset(USED)
    m.regs = [x.POISON] * 16
    m.regs[x.RSP] = x.STACK_TOP - 0x1000
    m.regs[x.RBX] = (0xA5A5A5A5 << 32) | nanos
    m.memory.write(m.regs[x.RSP] + 0xc, 4, packed)
    m.memory.write(m.regs[x.RSP] + 0x20, 8, seconds)
    pc, steps = CLOCK_START, 0
    while pc != CLOCK_END:
        row = m.cache.get(pc)
        if row is None:
            row = x.decode(m.read_code, pc)
            m.cache[pc] = row
        require(CLOCK_START <= pc < CLOCK_END, "left the clock block at %#x" % pc)
        pc = m.step(row)
        steps += 1
        require(steps < 200, "clock step limit")
    return m.regs[x.RSI]


def clock_inputs(rng, count):
    years = [-(1 << 18), -(1 << 18) + 1, -401, -400, -399, -1, 0, 1, 2, 4, 100, 400, 1600, 1969, 1970,
             1971, 2000, 2024, 2100, (1 << 18) - 1]
    ordinals = [0, 1, 59, 60, 365, 366, 367, 511]
    seconds = [0, 1, 86399, 86400, (1 << 31) - 1, 1 << 31, (1 << 32) - 1]
    nanos = [0, 999999, 1000000, 1000001, 999999999, 1000000000, (1 << 32) - 1]
    out = []
    for y in years:
        for o in ordinals:
            out.append((((y << 13) | (o << 4) | rng.randrange(16)) & 0xFFFFFFFF, rng.choice(seconds), rng.choice(nanos)))
    while len(out) < count:
        out.append((rng.getrandbits(32), rng.choice(seconds + [rng.getrandbits(32)] * 4),
                    rng.choice(nanos + [rng.getrandbits(32)] * 4)))
    return out


# ------------------------------------------------------------------ driver

def hexs(values):
    return ",".join("%x" % v for v in values) if values else "-"


def tsv_row(case, outcome):
    kind, sel, a48, a56, diag = outcome
    layout = case["layout"]
    lay = "%d/%d" % layout if case["store"] == "ring" else "h%d%s" % (layout[0], "" if layout[1] else "-null")
    first = case["rows"][0][0] if case["rows"] else None
    rows = ";".join("%s:%x:%x" % ("=" if i and k == first else "%x" % k, a, f)
                    for i, (k, a, f) in enumerate(case["rows"])) or "-"
    hit = case["lookup"] in case["keys"]
    index = case["keys"].index(case["lookup"]) if hit else None
    require(index == sel, "selected index")
    fields = [case["store"], lay, "%x:%x:%d" % case["progression"], "%x" % case["lookup"], str(case["tag"]),
              "%x" % case["word"], rows, "-" if sel is None else str(sel),
              "-" if sel is None else "%x" % case["w48"][sel], "-" if sel is None else "%x" % case["w56"][sel],
              kind, "-" if a48 is None else "%x" % a48, "-" if a56 is None else "%x" % a56, str(len(diag))]
    return "\t".join(fields)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cases", type=int, default=2048)
    parser.add_argument("--clock", type=int, default=2048)
    parser.add_argument("--seed", type=int, default=3908)
    parser.add_argument("--check", action="store_true", help="compare with the committed vectors and records")
    args = parser.parse_args()
    image = x.load_image()
    require(hashlib.sha256(image.blob).hexdigest() == TARGET, "target digest")
    facts = static_checks(image)

    rng = random.Random(args.seed)
    layout_rng = random.Random(args.seed + 1)
    cases = [make_case(rng, "ring" if i % 2 == 0 else "tree") for i in range(args.cases)]
    m = machine(image)
    lines, routes, diag_locs = [], {}, {}
    native = []
    for case in cases:
        got = interpret(m, case, layout_rng)
        want = spec_event(case)
        require(got[:4] == want[:4] and len(got[4]) == want[4],
                "case %d: native %s spec %s" % (len(native), got[:4] + (len(got[4]),), want))
        for loc in got[4]:
            diag_locs[hex(loc)] = diag_locs.get(hex(loc), 0) + 1
        native.append(got)
        key = "%s/%s" % (case["store"], got[0])
        routes[key] = routes.get(key, 0) + 1
        lines.append(tsv_row(case, got))
    coverage = {
        "ring_wrapped_hits": sum(1 for c, g in zip(cases, native) if c["store"] == "ring" and g[1] is not None
                                 and c["layout"][1] + g[1] >= c["layout"][0]),
        "tree_hits_by_height": {h: sum(1 for c, g in zip(cases, native) if c["store"] == "tree" and
                                       c["layout"][0] == h and g[1] is not None) for h in (0, 1, 2)},
        "changed_destinations": sum(1 for c, g in zip(cases, native) if g[0] == "accumulate" and
                                    (g[2], g[3]) != (c["w48"][g[1]], c["w56"][g[1]])),
        "saturated_destinations": sum(1 for g in native if g[0] == "accumulate" and MAX in (g[2], g[3])),
        "negative_word_bypass": sum(1 for c, g in zip(cases, native) if g[0] == "bypass" and c["word"] >> 63),
        "negative_word_convert": sum(1 for c, g in zip(cases, native) if g[0] == "convert" and c["tag"] == 200),
    }
    # Native byte patches: each must change at least one outcome.
    patch_effects = {}
    for name, patch in PATCHES.items():
        pm = machine(image, patch)
        prng = random.Random(args.seed + 1)
        changed = 0
        for case, base in zip(cases, native):
            try:
                got = interpret(pm, case, prng)
            except (Exception, SystemExit) as exc:  # noqa: BLE001  a patch may break a layout or invariant check
                got = ("error", str(exc))
            changed += got[:4] != base[:4]
        require(changed > 0, "patch %r changes nothing" % name)
        patch_effects[name] = changed
    mutant_effects = {}
    for mut in ("wrapping", "ignore_key", "per_row", "inclusive", "no_sign", "bt32"):
        changed = sum(1 for case in cases if spec_event(case, {mut})[:4] != spec_event(case)[:4])
        require(changed > 0, "mutant %s changes nothing" % mut)
        mutant_effects[mut] = changed

    # Clock block.
    crng = random.Random(args.seed + 2)
    cm = machine(image)
    clock_lines, clock_rows = [], clock_inputs(crng, args.clock)
    for packed, seconds, nanos in clock_rows:
        got = clock_native(cm, packed, seconds, nanos)
        want = clock_spec(packed, seconds, nanos)
        require(got == want, "clock %#x %#x %#x: native %#x spec %#x" % (packed, seconds, nanos, got, want))
        clock_lines.append("%x\t%x\t%x\t%x" % (packed, seconds, nanos, got))
    clock_patch_effects = {}
    for name, patch in CLOCK_PATCHES.items():
        pm = machine(image, patch)
        changed = sum(1 for p, s, n in clock_rows if clock_native(pm, p, s, n) != clock_spec(p, s, n))
        require(changed > 0, "clock patch %r changes nothing" % name)
        clock_patch_effects[name] = changed
    clock_mutants = {}
    for mut in ("unsigned_year", "signed_seconds", "round_nanos", "no_clamp"):
        changed = sum(1 for p, s, n in clock_rows if clock_spec(p, s, n, {mut}) != clock_spec(p, s, n))
        require(changed > 0, "clock mutant %s changes nothing" % mut)
        clock_mutants[mut] = changed
    nonpositive = [i for i, (p, _, _) in enumerate(clock_rows) if (p - (1 << 32) if p >> 31 else p) >> 13 <= 0]
    # Every nonpositive year lies more than 719018 days before 1970; u32 seconds cannot offset that.
    require(all(clock_lines[i].endswith("\t0") for i in nonpositive), "nonpositive year above zero")
    clock_cover = {"clamped": sum(1 for line in clock_lines if line.endswith("\t0")),
                   "nonpositive_years_all_zero": len(nonpositive)}

    header = ("# RE-004 #3908 event vectors from machine replay of #115 0x2d301b0 (see research/work-items/"
              "RE-004-node115-spot-quantity-event-replay). keys = start:stride:count. Entry i holds pattern(i) with\n"
              "# +0 = 0 and words +48/+56 = (0x4848 << 48 | i, 0x5656 << 48 | i), except the selected entry (before48/56).\n"
              "# Rows: key600:amount608:fixed616, key '=' repeats row zero. after48/56: selected entry after the event.\n"
              "store\tlayout\tkeys\tlookup\ttag\tword\trows\tsel\tbefore48\tbefore56\troute\tafter48\tafter56\tdiag\n")
    event_text = header + "\n".join(lines) + "\n"
    clock_text = ("# RE-004 #3908 clock vectors from machine replay of #115 [0x2d36d3d,0x2d36ddf); hex fields.\n"
                  "packed\tseconds\tnanos\tms\n" + "\n".join(clock_lines) + "\n")
    records = {
        "target": TARGET,
        "seed": args.seed,
        "static": facts,
        "event": {"cases": len(cases), "routes": dict(sorted(routes.items())), "coverage": coverage,
                  "diagnostic_calls": dict(sorted(diag_locs.items())), "patch_effects": patch_effects,
                  "mutant_effects": mutant_effects,
                  "vectors_sha256": hashlib.sha256(event_text.encode()).hexdigest()},
        "clock": {"cases": len(clock_rows), "coverage": clock_cover, "patch_effects": clock_patch_effects,
                  "mutant_effects": clock_mutants,
                  "vectors_sha256": hashlib.sha256(clock_text.encode()).hexdigest()},
    }
    text = json.dumps(records, indent=1, sort_keys=True) + "\n"
    if args.check:
        require(EVENT_TSV.read_text() == event_text, "event vectors differ from the committed file")
        require(CLOCK_TSV.read_text() == clock_text, "clock vectors differ from the committed file")
        require(RECORDS.read_text() == text, "records differ from the committed file")
        print("verify: committed vectors and records reproduced")
    else:
        EVENT_TSV.write_text(event_text)
        CLOCK_TSV.write_text(clock_text)
        RECORDS.write_text(text)
    print(json.dumps({"event": records["event"], "clock": records["clock"]}, indent=1, sort_keys=True))


if __name__ == "__main__":
    main()
