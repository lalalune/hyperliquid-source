#!/usr/bin/env python3
"""RE-004 #3913: the #115 claim writer 0x3c17fc0 moves ledger word U into word C (interpreted).

Reads the pinned ELF only; the binary is never executed.

The writer runs from entry to return with tools/x86_115.py on the per-user token ledger at user
value +0xa0 (the ledger of ../RE-004-i3913-token-ledger-fields: 48-byte cells V/U/C/r/F/T) in deque,
wrapped deque and B-tree layouts. Target code: the writer, the iterator 0x4506370, the two scale
functions 0x3c49360 (slot 0x64e7168) and 0x4217e60, the u128 quotient 0x63efec0 (slot 0x64dfaf8)
and the vector growth 0x43bbbf0 (slot 0x64e64d8) with the code it reaches. Hooked: the user lookup
0x4717930 (IndexMap::get; argument-checked, returns the fixture user or none), the allocator slots
(bump allocator), the report slot 0x64e4ea8 (logged and returned from) and the panic slots (stop the
case, keeping the memory written before).

Every case must equal the independent model below (result tag, claimed (token, amount) list in
order, every word of every ledger row, ledger shape, reports, panic). One-byte mutations of the
writer and the scale functions must each change an observation.

    python3 -B research/work-items/RE-004-i3913-reward-claim-emulation/verify.py [--write]

--write regenerates cases.tsv (read by the Rust test); without it the file must equal the
regenerated text.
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


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / "research/work-items" / rel)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


rl = _load("i3913_ledger", "RE-004-i3913-referral-ledger-writers/verify.py")
require, raw, Panic = rl.require, rl.raw, rl.Panic

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
U64 = (1 << 64) - 1
H = x.HEAP_BASE
F, E, USER, OUT, CTX, TOKENS = H + 0x1000, H + 0x2000, H + 0x3000, H + 0x3100, H + 0x3200, H + 0x4000
MISSING = H + 0x3080
TOKEN_SIZE = 0x158
WRITER, ITER, POW, CONVERT, DIV, GROW, GET = (0x3C17FC0, 0x4506370, 0x3C49360, 0x4217E60, 0x63EFEC0,
                                             0x43BBBF0, 0x4717930)
LOC_ADD = 0x6487460
PANIC_SLOTS = tuple(sorted(set(rl.PANIC_SLOTS) | {0x64DF848}))
USER_KEY, OTHER_KEY = bytes(range(1, 21)), bytes(range(0x41, 0x55))
FLOOR = 100_000_000

FDES = {WRITER: 0x3C18252, ITER: 0x45065C0, POW: 0x3C49433, CONVERT: 0x4217F8B, GET: 0x4717A03}

# (VA, bytes, what the instruction does for the claim)
FACTS = [
    (0x3C17FD6, "488dbeb0000000", "leaq 0xb0(%rsi),%rdi: the user map of the fee state"),
    (0x3C17FE0, "e84bf9af00", "callq 0x4717930 (IndexMap::get of the 20-byte user)"),
    (0x3C18005, "488b88a0000000", "movq 0xa0(%rax),%rcx: the ledger at user value +0xa0"),
    (0x3C1800F, "48f7da", "negq %rdx: i64::MIN marks the B-tree"),
    (0x3C18094, "486bfa38", "imulq $0x38: 56-byte deque rows"),
    (0x3C180F3, "e878e28e00", "callq 0x4506370: next (key, value) of the ledger"),
    (0x3C18104, "4c8b7208", "movq 0x8(%rdx),%r14: cell word 1 (U)"),
    (0x3C18118, "ff154af08c02", "callq *0x64e7168 (0x3c49360): 10^(token0 +0x49 - token +0x48)"),
    (0x3C1811E, "bf00e1f505", "movl $100000000,%edi"),
    (0x3C18130, "e82bfd5f00", "callq 0x4217e60: floor(1e8 * 10^(+0x49 - +0x48) / denominator)"),
    (0x3C18135, "4939d6", "cmpq %rdx,%r14"),
    (0x3C18138, "0f93c1", "setae %cl: U at least the floor"),
    (0x3C1813B, "20c1", "andb %al,%cl: and the floor fits u64"),
    (0x3C18147, "49c7442408000000" "00", "movq $0,0x8(%r12): U cleared"),
    (0x3C18150, "498b5c2410", "movq 0x10(%r12),%rbx: cell word 2 (C)"),
    (0x3C18158, "4c01f0", "addq %r14,%rax: C + U"),
    (0x3C1815D, "4989442410", "movq %rax,0x10(%r12): C stored"),
    (0x3C18185, "48892c08", "movq %rbp,(%rax,%rcx): result row token"),
    (0x3C18189, "4c89740808", "movq %r14,0x8(%rax,%rcx): result row amount (the old U)"),
    (0x3C181ED, "66c703a201", "movw $0x1a2,(%rbx): at least one claim"),
    (0x3C18046, "66c703aa00", "movw $0xaa,(%rbx): user missing"),
    (0x3C1813D, "6641bdab00", "movw $0xab,%r13w: some U was nonzero"),
    (0x3C4937F, "4869d658010000", "imulq $0x158,%rsi,%rdx: 0x158-byte token records"),
    (0x3C4937B, "0fb64849", "movzbl 0x49(%rax),%ecx: token 0 byte +0x49"),
    (0x3C49386, "2a4c1048", "subb 0x48(%rax,%rdx),%cl: minus token byte +0x48"),
    (0x4217E81, "0fb6540849", "movzbl 0x49(%rax,%rcx),%edx: token byte +0x49"),
    (0x4217E86, "2a540848", "subb 0x48(%rax,%rcx),%dl: minus token byte +0x48"),
]

# (address, original byte, replacement, what changes)
CONTROLS = [
    (0x3C18107, 0x08, 0x10, "U read from word 2"),
    (0x3C18139, 0x93, 0x97, "setae becomes seta: U equal to the floor is dust"),
    (0x3C1814B, 0x08, 0x18, "word 3 cleared instead of U"),
    (0x3C18154, 0x10, 0x18, "C read from word 3"),
    (0x3C18161, 0x10, 0x20, "sum stored to word 4"),
    (0x3C1811F, 0x00, 0x01, "floor numerator 1e8 + 1"),
    (0x3C1810B, 0x74, 0x75, "zero-U skip inverted"),
    (0x3C1815B, 0x72, 0x73, "carry test inverted"),
    (0x3C4937E, 0x49, 0x48, "denominator from token 0 byte +0x48"),
    (0x4217E85, 0x49, 0x48, "numerator exponent zero"),
]


def word_value(key, word):
    """Distinct untouched words (cells V, r, F, T stay as given)."""
    return rl.filler(key, word)


def cells(rows):
    """rows: (key, U, C) -> (key, six words)."""
    return [(k, (word_value(k, 0), u, c, word_value(k, 3), word_value(k, 4), word_value(k, 5)))
            for k, u, c in rows]


def deque(rows, cap, head=0):
    return {"kind": "deque", "rows": cells(rows), "cap": cap, "head": head}


def tree(rows, leaves):
    return {"kind": "tree", "rows": cells(rows), "leaves": leaves}


# Token records: (byte +0x48, byte +0x49). Byte +0x49 of token 0 enters every floor.
# Floors: 0, 1, 2: 1e8; 3: 1e5; 4: 1e27 (does not fit u64); 5: 1e18; 6: 1e6; 7: 1e19.
META = [(2, 8), (2, 8), (0, 8), (5, 5), (8, 27), (8, 18), (1, 6), (0, 19)]

SAT = U64 - 99
MANY = [(k, FLOOR + k, k) for k in range(12)]


CASES = [
    ("missing user", None, META, False),
    ("empty deque", deque([], 0), META, True),
    ("all U zero", deque([(0, 0, 5), (1, 0, 0)], 4, 1), META, True),
    ("dust only", deque([(0, FLOOR - 1, 0), (1, 7, 3)], 4), META, True),
    ("exact floor", deque([(0, FLOOR, 0)], 1), META, True),
    ("mixed deque", deque([(1, 2 * FLOOR, 10), (0, FLOOR - 1, 0), (2, 5, 0), (3, 1, 9), (6, 0, 4)], 8), META, True),
    ("wrapped deque", deque([(3, 1, 0), (1, FLOOR, 1), (0, 3 * FLOOR, 2), (2, 1_000_000, 3)], 4, 3), META, True),
    ("floor does not fit", deque([(4, U64, 0), (0, FLOOR, 0)], 2), META, True),
    ("floors of tokens 3, 5, 6 and 7", deque([(5, 10 ** 18, 0), (6, 999_999, 0), (3, 100_000, 7),
                                              (7, 10 ** 19, 0), (2, FLOOR, 0)], 8, 6), META, True),
    ("one below the floors", deque([(5, 10 ** 18 - 1, 0), (7, 10 ** 19 - 1, 0), (3, 99_999, 0)], 4), META, True),
    ("C saturates", deque([(0, 500_000_000, SAT), (1, FLOOR, U64)], 2), META, True),
    ("twelve claims grow the vector", deque(MANY, 16, 9), [(2, 8)] * 12, True),
    ("tree ascending", tree([(k, FLOOR * (k % 3), k) for k in range(0, 23)], [11, 11]), [(2, 8)] * 23, True),
    ("tree 35 rows", tree([(k, (k % 2) * FLOOR + (k % 5), 0) for k in range(35)], [8, 8, 8, 8]), [(2, 8)] * 35, True),
    ("key past the token list", deque([(0, FLOOR, 0), (9, 5, 0), (1, FLOOR, 0)], 4), META, True),
    ("zero-U key past the list is skipped", deque([(9, 0, 0), (1, FLOOR, 0)], 4), META, True),
    ("negative exponent", deque([(0, FLOOR, 0), (1, FLOOR, 0)], 2), [(2, 8), (9, 8)], True),
    ("numerator exponent 20", deque([(0, FLOOR, 0), (1, FLOOR, 0)], 2), [(2, 8), (0, 20)], True),
    ("denominator exponent 20", deque([(0, FLOOR, 0)], 1), [(2, 22)], True),
]


# ---------------------------------------------------------------- run

class Run:
    def __init__(self, image, spec, meta, present, patches=None):
        m = x.Machine(image, patches)
        self.m = m
        mem = m.memory
        mem.reset(rl.USED)
        heap = rl.Heap(mem)
        mem.put_bytes(F, bytes(0x200))
        mem.put_bytes(E, bytes(0x100))
        mem.put_bytes(USER, USER_KEY)
        mem.put_bytes(MISSING, OTHER_KEY)
        mem.put_bytes(OUT, bytes([0xA5]) * 0x20)
        mem.put_bytes(CTX, bytes(0x40))
        mem.put_bytes(TOKENS, bytes([0xC3]) * (TOKEN_SIZE * len(meta)))
        for i, (d, w) in enumerate(meta):
            mem.write(TOKENS + TOKEN_SIZE * i + 0x48, 1, d)
            mem.write(TOKENS + TOKEN_SIZE * i + 0x49, 1, w)
        mem.write(CTX + 0x20, 8, TOKENS)
        mem.write(CTX + 0x28, 8, len(meta))
        self.present = present
        if spec is None:
            spec = deque([], 0)
        if spec["kind"] == "deque":
            rl.put_deque(mem, heap, E + 0xA0, spec["rows"], spec["cap"], spec["head"])
        else:
            rl.put_tree(mem, heap, E + 0xA0, spec["rows"], spec["leaves"])
        self.before = rl.read_ledger(mem, E + 0xA0)
        self.fixture_blocks = dict(heap.blocks)
        self.heap_next = rl.ALLOC_LOW
        self.allocs, self.frees, self.reports, self.lookups = {}, [], [], 0
        mem.statics.update(rl.got_values(image))
        MB = x.MARK_BASE
        for slot, mark, hook in ((rl.ALLOC_SLOT, MB + 0x500, self.on_alloc),
                                 (rl.DEALLOC_SLOT, MB + 0x600, self.on_dealloc),
                                 (rl.REALLOC_SLOT, MB + 0xA00, self.on_realloc),
                                 (rl.REPORT_SLOT, MB + 0xB00, self.on_report)):
            mem.statics[slot] = mark
            m.slots[mark] = hook
        for slot in PANIC_SLOTS:
            mem.statics[slot] = MB + 0x700 + (slot & 0xFFF)
            m.slots[MB + 0x700 + (slot & 0xFFF)] = self.on_panic
        m.calls.update({GET: self.on_get})
        m.real = rl.Everything(set(m.calls))

    def on_get(self, m):
        require(m.regs[x.RDI] == F + 0xB0, "get of the state +0xb0 map")
        key = m.memory.bytes_at(m.regs[x.RSI], 20)
        require(key in (USER_KEY, OTHER_KEY), "user key")
        self.lookups += 1
        m.regs[x.RAX] = E if (key == USER_KEY and self.present) else 0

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
        require(self.heap_next <= rl.ALLOC_HIGH, "allocator area")
        m.memory.put_bytes(at, bytes([0xA5]) * size)
        self.allocs[at] = size
        m.regs[x.RAX] = at

    def on_realloc(self, m):
        old, size = m.regs[x.RDI], m.regs[x.RSI]
        known = self.allocs.get(old)
        require(known is not None and 0 < size < 0x100000, "realloc of %#x to %#x" % (old, size))
        data = m.memory.bytes_at(old, min(known, size))
        self.alloc(m, size)
        m.memory.put_bytes(m.regs[x.RAX], data)
        self.frees.append(old)
        m.memory.put_bytes(old, bytes([0x5A]) * known)

    def on_dealloc(self, m):
        at, size = m.regs[x.RDI], m.regs[x.RSI]
        known = self.allocs.get(at)
        require(known is not None and size <= known, "dealloc of %#x size %#x" % (at, size))
        self.frees.append(at)
        m.memory.put_bytes(at, bytes([0x5A]) * size)

    def run(self):
        m = self.m
        key_at = USER if self.present else MISSING
        panic = False
        try:
            m.run(WRITER, {x.RDI: OUT, x.RSI: F, x.RDX: key_at, x.RCX: CTX})
        except Panic:
            panic = True
        after = rl.read_ledger(m.memory, E + 0xA0)
        if panic:
            return {"tag": "panic", "claims": (), "before": self.before, "after": after,
                    "reports": tuple(self.reports), "lookups": self.lookups}
        tag = m.memory.read(OUT, 2)
        claims = ()
        if tag == 0x1A2:
            cap, ptr, length = (m.memory.read(OUT + 8 * i, 8) for i in (1, 2, 3))
            require(length <= cap and self.allocs.get(ptr) == 16 * cap, "result vector %#x/%d/%d" % (ptr, cap, length))
            claims = tuple(struct.unpack("<2Q", m.memory.bytes_at(ptr + 16 * i, 16)) for i in range(length))
        live = set(self.allocs) - set(self.frees)
        require(live == ({m.memory.read(OUT + 16, 8)} if tag == 0x1A2 else set()), "only the result vector stays allocated")
        return {"tag": tag, "claims": claims, "before": self.before, "after": after,
                "reports": tuple(self.reports), "lookups": self.lookups}


def run_all(image, patches=None):
    rows, seen = {}, set()
    for label, spec, meta, present in CASES:
        run = Run(image, spec, meta, present, patches)
        try:
            rows[label] = run.run()
        except (x.Halt, ValueError, x.EvidenceError) as error:
            rows[label] = ("stopped", type(error).__name__, str(error))
        seen |= run.m.seen
    return rows, seen


# ---------------------------------------------------------------- model and checks

def pow10(exponent):
    """10^e as the target's square-and-multiply: e < 0 or 10^e above u64 panics."""
    if exponent < 0 or 10 ** exponent > U64:
        raise Panic
    return 10 ** exponent


def order(spec):
    """Iteration order of the stored ledger: deque from its head, tree by ascending key."""
    rows = spec["rows"] if spec else []
    return sorted(rows) if spec and spec["kind"] == "tree" else list(rows)


def model(spec, meta, present):
    """Independent expectation of the writer on one ledger.

    For each row with U != 0, in iteration order: some U was nonzero (tag 0xab); the floor is
    floor(1e8 * 10^(w_k - d_k) / 10^(w_0 - d_k)) with d/w the token bytes +0x48/+0x49 (an index
    past the list, a negative exponent or a power above u64 panics, keeping earlier writes);
    if the floor fits u64 and U >= floor, U becomes 0, C += U (saturating, one report) and
    (key, U) is appended. Tag 0x1a2 when something was claimed, else 0xab or 0xaa.
    """
    if not present:
        return "0xaa", (), (), False
    rows = order(spec)
    table = {k: list(w) for k, w in rows}
    tag, claims, reports = 0xAA, [], []
    try:
        for key, _ in rows:
            cell = table[key]
            pending = cell[1]
            if pending == 0:
                continue
            tag = 0xAB
            if key >= len(meta):
                raise Panic
            denominator = pow10(meta[0][1] - meta[key][0])
            floor = FLOOR * pow10(meta[key][1] - meta[key][0]) // denominator
            if floor > U64 or pending < floor:
                continue
            cell[1] = 0
            if cell[2] + pending > U64:
                reports.append(LOC_ADD)
            cell[2] = min(cell[2] + pending, U64)
            claims.append((key, pending))
    except Panic:
        return "panic", (), tuple(reports), tuple((k, tuple(table[k])) for k, _ in rows)
    result = "%#x" % (0x1A2 if claims else tag)
    return result, tuple(claims), tuple(reports), tuple((k, tuple(table[k])) for k, _ in rows)


def check_rows(rows):
    for label, spec, meta, present in CASES:
        row = rows[label]
        require(not isinstance(row, tuple), "%s: %r" % (label, row))
        tag, claims, reports, after = model(spec, meta, present)
        got_tag = row["tag"] if row["tag"] == "panic" else "%#x" % row["tag"]
        require(got_tag == tag, "%s: tag %s, model %s" % (label, got_tag, tag))
        require(row["claims"] == claims, "%s: claims %r, model %r" % (label, row["claims"], claims))
        require(row["reports"] == reports, "%s: reports %r" % (label, row["reports"]))
        kind_b, rows_b, shape_b = row["before"]
        kind_a, rows_a, shape_a = row["after"]
        require((kind_a, shape_a) == (kind_b, shape_b), label + ": ledger shape changed")
        want = after if after else rows_b
        stored = {k: w for k, w in rows_a}
        require(len(stored) == len(rows_a) and {k: tuple(w) for k, w in want} == stored,
                label + ": ledger words differ from the model")
        require(row["lookups"] == 1, label + ": one user lookup")


def static_facts(image):
    for start, end in FDES.items():
        require(image.exact_fde(start) == (start, end), "FDE %#x" % start)
    for va, hexbytes, text in FACTS:
        data = bytes.fromhex(hexbytes)
        require(raw(image, va, len(data)) == data,
                "bytes at %#x (%s): %s" % (va, text, raw(image, va, len(data)).hex()))
    return len(FDES), len(FACTS)


def slot_callers(image, target):
    """Relative slots holding target and every ff15 call in .text through one of them (byte scan)."""
    slots = sorted(s for s, a in image.relative().items() if a == target)
    text = image.named[".text"]
    blob = raw(image, text["address"], text["size"])
    sites = []
    at = blob.find(b"\xff\x15")
    while at >= 0:
        if at + 6 <= len(blob):
            dest = text["address"] + at + 6 + struct.unpack_from("<i", blob, at + 2)[0]
            if dest in slots:
                sites.append(text["address"] + at)
        at = blob.find(b"\xff\x15", at + 1)
    return slots, sites


def fmt_meta(meta):
    return ",".join("%d:%d" % dw for dw in meta)


def fmt_cells(rows):
    parts = []
    for k, w in rows:
        if len(w) < 3:
            raise ValueError("row has fewer than three words")
        parts.append("%d:%d:%d" % (k, w[1], w[2]))
    return ",".join(parts) or "-"


def tsv(rows):
    lines = ["# RE-004-i3913-reward-claim-emulation: interpreted cases of the #115 claim writer 0x3c17fc0",
             "# label, user present (0/1), token bytes (+0x48:+0x49 per token), kind, rows in iteration order"
             " before (key:U:C), result (0xaa, 0xab, 0x1a2 or panic), claims (key:amount), rows after (key:U:C),"
             " saturation reports"]
    for label, spec, meta, present in CASES:
        row = rows[label]
        kind, _, _ = row["before"]
        before = order(spec) if spec else []
        after = {k: w for k, w in row["after"][1]}
        tag = row["tag"] if row["tag"] == "panic" else "%#x" % row["tag"]
        lines.append("\t".join([
            label, "1" if present else "0", fmt_meta(meta), kind,
            fmt_cells(before), tag, ",".join("%d:%d" % c for c in row["claims"]) or "-",
            fmt_cells([(k, after[k]) for k, _ in before]), str(len(row["reports"]))]))
    return "\n".join(lines) + "\n"


def key(rows):
    return repr(sorted((k, v if isinstance(v, tuple) else sorted(v.items())) for k, v in rows.items()))


def check(write=False):
    image = x.load_image(x.BINARY, SHA)
    fdes, facts = static_facts(image)
    slots, sites = slot_callers(image, WRITER)
    require(slots == [0x64E7A18] and sites == [0x2BFB874, 0x54E2966, 0x54E3076],
            "writer reached only through slot 0x64e7a18 from three sites")
    require(not rl.direct_callers(image, WRITER), "no direct call of the writer")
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
    tags = {}
    for row in rows.values():
        t = row["tag"] if row["tag"] == "panic" else "%#x" % row["tag"]
        tags[t] = tags.get(t, 0) + 1
    return {
        "target_sha256": SHA,
        "fdes_checked": fdes,
        "byte_facts": facts,
        "writer_slot_callers": {"%#x" % sl: ["%#x" % c for c in sites] for sl in slots},
        "cases": len(rows),
        "results": dict(sorted(tags.items())),
        "claims": sum(len(r["claims"]) for r in rows.values()),
        "functions_run_as_target_code": len(ran),
        "distinct_instructions_run": sum(ran.values()),
        "instructions_by_function": {"%#x" % k: v for k, v in sorted(ran.items())},
        "writer_instructions_not_run": ["%#x" % va for va in sorted(
            r.va for r in x.decode_range(image, WRITER, FDES[WRITER]) if r.va not in seen)],
        "controls_detected": "%d of %d" % (len(detected), len(CONTROLS)),
        "outputs_sha256": hashlib.sha256(base.encode()).hexdigest(),
        "cases_tsv_sha256": hashlib.sha256(text.encode()).hexdigest(),
    }


if __name__ == "__main__":
    print(json.dumps(check("--write" in sys.argv[1:]), indent=1))
