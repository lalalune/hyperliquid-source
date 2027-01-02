#!/usr/bin/env python3
"""RE-004 #3913: interpret node #115 approve_builder_fee 0x3c1a510..0x3c1ae41 on state-machine cases.

Reads the pinned ELF only; the binary is never executed. The shared offline interpreter
tools/x86_115.py walks the writer from its entry to its return. Arguments (observed from the entry):
rdi = out (status word at +0), rsi = fee tracker, rdx = user key (20 bytes), rcx = builder key
(20 bytes), r8 = raw u64 fee. Boundaries:

* 0x4717440 (user map hash), 0x3ee6280 (user lookup) and 0x4717c50 (user entry) are hooks that check
  their arguments; the entry hook returns the user row (+0x80 map header, +0x88 buffer, +0x90 head,
  +0x98 length) or builds the empty row of a vacant user;
* the builder deque search 0x4553fd0 and the deque slide 0x456fb70 run as target code (binary search
  by memcmp of the full 20-byte key; element size 0x20, fee at element +0x18, ring indexing mod
  capacity); memcmp (slot 0x64dfb50) and memmove (slot 0x64df568) are modeled;
* the deque insertion 0x4549b40 (rdi = map, rsi = index, rdx = item) and, for a map in tree form
  (header word 0x8000000000000000), the tree removal 0x3901f10 are hooks that check their arguments.

    python3 research/work-items/RE-004-node115-approve-builder-fee-emulation-115/verify.py [--write]

--write regenerates cases.tsv, the vectors read by src/node115-fees/tests/approve_builder_fee_emulation.rs.
Without it the file must equal the regenerated text.
"""

import hashlib
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x3C1A510, 0x3C1AE41
HASH, FIND, ENTRY, SEARCH, SLIDE, INSERT, TREE_REMOVE = (
    0x4717440, 0x3EE6280, 0x4717C50, 0x4553FD0, 0x456FB70, 0x4549B40, 0x3901F10)
SLOT_MEMCMP, SLOT_MEMMOVE = 0x64DFB50, 0x64DF568
TREE = 0x8000000000000000
HASH_VALUE = 0x5EED
OK, TOO_MANY = 0x1A2, 0x13C

H = x.HEAP_BASE
TRACKER, USER_AT, BUILDER_AT, OUT = H + 0x1000, H + 0x2000, H + 0x2100, H + 0x2200
ROW, BUFFER = H + 0x3000, H + 0x8000
USED = 0x10000
MARK_MEMCMP, MARK_MEMMOVE = x.MARK_BASE + 0x100, x.MARK_BASE + 0x200
HASH_A, HASH_B = 0x1111111122222222, 0x3333333344444444


def require(condition, label):
    if not condition:
        raise ValueError(label)


def key(first, last=None):
    """A 20-byte key whose first byte is `first` and whose last byte is `last` (default: the same)."""
    last = first if last is None else last
    return bytes([first]) + bytes([first]) * 18 + bytes([last])


# Sorted rows by the full 20-byte comparison.
def rows_of(count, first=1):
    return [(key(first + 2 * i), 1000 + i) for i in range(count)]


U64 = (1 << 64) - 1
NEG_ZERO = 0x8000000000000000
NAN_BITS = 0x7FF8000000000000
# A case: (label, user row kind, rows, head, spare capacity, builder, raw fee)
# kind: None (vacant user), "deque", "tree" (rows then stand for the logical set; the tree hook owns it).
CASES = []


def case(label, kind, rows, builder, fee, head=0, spare=0):
    CASES.append((label, kind, sorted(rows), builder, fee, head, spare))


# Vacant user.
case("vacant user, zero fee: the user row is created, nothing approved", None, [], key(9), 0)
case("vacant user, nonzero fee: one approval", None, [], key(9), 5)
# Insertions into deques of every logical size, at the front, middle and back.
for n in range(0, 11):
    base = rows_of(n, 10)
    case("count %d: new key sorts first" % n, "deque", base, key(5), 7)
    case("count %d: new key sorts last" % n, "deque", base, key(200), 7)
    if n:
        case("count %d: new key sorts in the middle" % n, "deque", base, key(11 + 2 * (n // 2)), 7)
# Replacement of an existing fee.
for n in (1, 2, 5, 10):
    base = rows_of(n, 10)
    for at, name in ((0, "first"), (n // 2, "middle"), (n - 1, "last")):
        case("count %d: replace the %s fee" % (n, name), "deque", base, base[at][0], 9_999)
# The count gate: more than ten approvals rejects every nonzero fee, replacements included.
for n in (11, 12, 20, 31):
    base = rows_of(n, 10)
    case("count %d: new key is refused with 0x13c" % n, "deque", base, key(5), 7)
    case("count %d: replacing the first fee is refused with 0x13c" % n, "deque", base, base[0][0], 7)
    case("count %d: replacing the last fee is refused with 0x13c" % n, "deque", base, base[-1][0], 7)
# Zero fee removes, from every position and size, and bypasses the count gate.
for n in (1, 2, 3, 5, 10, 11, 20, 31):
    base = rows_of(n, 10)
    for at, name in ((0, "first"), (n // 2, "middle"), (n - 1, "last")):
        case("count %d: zero fee removes the %s key" % (n, name), "deque", base, base[at][0], 0)
    case("count %d: zero fee for an absent key changes nothing" % n, "deque", base, key(5), 0)
case("empty row: zero fee for an absent key", "deque", [], key(5), 0)
# Raw fee bits: the zero test is on the raw word, so -0.0 and NaN are nonzero fees.
case("negative-zero fee bits are a nonzero fee: inserted", "deque", rows_of(3, 10), key(5), NEG_ZERO)
case("negative-zero fee bits above ten approvals are refused", "deque", rows_of(11, 10), key(5), NEG_ZERO)
case("NaN fee bits are a nonzero fee: inserted", "deque", rows_of(3, 10), key(5), NAN_BITS)
case("fee 1 (smallest raw word) replaces", "deque", rows_of(3, 10), rows_of(3, 10)[1][0], 1)
case("fee u64::MAX replaces", "deque", rows_of(3, 10), rows_of(3, 10)[1][0], U64)
# Full 20-byte keys: neighbours that differ only in the first or the last byte.
case("neighbour differing in the last byte is a different key", "deque", [(key(10, 1), 11), (key(10, 3), 12)], key(10, 2), 5)
case("neighbour differing in the first byte is a different key", "deque", [(key(10, 5), 11), (key(12, 5), 12)], key(11, 5), 5)
case("remove with a last-byte neighbour present", "deque", [(key(10, 1), 11), (key(10, 3), 12)], key(10, 1), 0)
# Ring layouts: the live rows wrap around the end of the buffer.
for n, head, spare in ((3, 2, 0), (3, 4, 2), (5, 4, 0), (10, 9, 1), (11, 3, 0), (31, 20, 1)):
    base = rows_of(n, 10)
    case("wrapped ring (n=%d head=%d): replace the last key" % (n, head), "deque", base, base[-1][0], 9_999, head, spare)
    case("wrapped ring (n=%d head=%d): zero fee removes the middle key" % (n, head), "deque", base, base[n // 2][0], 0, head, spare)
    case("wrapped ring (n=%d head=%d): zero fee removes the first key" % (n, head), "deque", base, base[0][0], 0, head, spare)
    if n <= 10:
        case("wrapped ring (n=%d head=%d): insert in the middle" % (n, head), "deque", base, key(10 + n, 0x44), 5, head, spare)
# Tree-form maps hold more than 32 approvals: nonzero fees are refused, zero fees go to the tree.
tree = rows_of(40, 10)
case("tree form: new key is refused with 0x13c", "tree", tree, key(5), 7)
case("tree form: replacement is refused with 0x13c", "tree", tree, tree[7][0], 7)
case("tree form: zero fee removes a present key", "tree", tree, tree[7][0], 0)
case("tree form: zero fee for an absent key changes nothing", "tree", tree, key(5), 0)

# One-byte controls (address, original, replacement, label). Each must change some interpreted output.
CONTROLS = [
    (0x3C1A5A3, 0x74, 0x75, "user found test inverted"),
    (0x3C1A5FB, 0x84, 0x85, "zero-fee test inverted"),
    (0x3C1A603, 0x98, 0x90, "count read from the head word"),
    (0x3C1A609, 0x3C, 0x3D, "refusal status 0x13d"),
    (0x3C1A60E, 0x0A, 0x0B, "limit eleven"),
    (0x3C1A610, 0x87, 0x86, "count gate inverted"),
    (0x3C1A61C, 0x81, 0x80, "nonzero fee takes the tree form test inverted"),
    (0x3C1A697, 0x81, 0x80, "zero fee takes the tree form test inverted"),
    (0x3C1A760, 0xA2, 0xA3, "success status 0x1a3 on a missing key"),
    (0x3C1A765, 0x85, 0x84, "builder found test inverted (zero fee)"),
    (0x3C1A9DD, 0x84, 0x85, "builder found test inverted (nonzero fee)"),
    (0x3C1AB50, 0x90, 0x98, "replacement indexes from the length"),
    (0x3C1AB5E, 0x43, 0x42, "replacement wrap test inverted"),
    (0x3C1AB6D, 0x05, 0x04, "element size 0x10"),
    (0x3C1AB75, 0x18, 0x20, "fee stored at element +0x20"),
]


def raw(image, va, count):
    at = image.offset(va)
    return bytes(image.blob[at:at + count])


class Run:
    def __init__(self, image, case_, patches=None):
        self.label, self.kind, self.rows, self.builder, self.fee, self.head, self.spare = case_
        self.trace = []
        self.tree = {}
        m = x.Machine(image, patches)
        mem = m.memory
        mem.reset(USED)
        self.m = m
        self.brk = BUFFER
        mem.statics.update({SLOT_MEMCMP: MARK_MEMCMP, SLOT_MEMMOVE: MARK_MEMMOVE})
        m.real = frozenset({SEARCH, SLIDE})
        m.slots.update({MARK_MEMCMP: self.on_memcmp, MARK_MEMMOVE: self.on_memmove})
        m.calls.update({HASH: self.on_hash, FIND: self.on_find, ENTRY: self.on_entry, INSERT: self.on_insert,
                        TREE_REMOVE: self.on_tree_remove})
        mem.put_bytes(TRACKER, bytes(0x200))
        mem.write(TRACKER + 0xE8, 8, HASH_A)
        mem.write(TRACKER + 0xF0, 8, HASH_B)
        mem.put_bytes(USER_AT, key(0x77))
        mem.put_bytes(BUILDER_AT, self.builder)
        mem.put_bytes(OUT, bytes(8))
        mem.put_bytes(ROW, bytes(0x200))
        if self.kind == "deque":
            self.write_ring(self.rows, self.head, self.spare)
        elif self.kind == "tree":
            self.tree = dict(self.rows)
            mem.write(ROW + 0x80, 8, TREE)
            mem.write(ROW + 0x88, 8, H + 0x7000)
            mem.write(ROW + 0x98, 8, len(self.rows))

    def write_ring(self, rows, head, spare):
        mem = self.m.memory
        cap = len(rows) + spare
        if rows:
            cap = max(cap, head + 1) if head else cap
        buf = self.brk
        self.brk += 0x20 * max(cap, 1) + 0x40
        mem.put_bytes(buf, bytes(0x20 * max(cap, 1)))
        for i, (k, fee) in enumerate(rows):
            at = buf + 0x20 * ((head + i) % cap)
            mem.put_bytes(at, k)
            mem.write(at + 0x18, 8, fee)
        mem.write(ROW + 0x80, 8, cap)
        mem.write(ROW + 0x88, 8, buf)
        mem.write(ROW + 0x90, 8, head % cap if cap else 0)
        mem.write(ROW + 0x98, 8, len(rows))

    def ring(self):
        mem = self.m.memory
        cap, buf, head, length = (mem.read(ROW + o, 8) for o in (0x80, 0x88, 0x90, 0x98))
        return [(mem.bytes_at(buf + 0x20 * ((head + i) % cap), 20), mem.read(buf + 0x20 * ((head + i) % cap) + 0x18, 8))
                for i in range(length)]

    def key(self, at):
        return self.m.memory.bytes_at(at, 20)

    def on_hash(self, m):
        require(m.regs[x.RDI] == HASH_A and m.regs[x.RSI] == HASH_B, "hash arguments")
        self.trace.append("hash")
        m.regs[x.RAX] = HASH_VALUE

    def on_find(self, m):
        require(m.regs[x.RDI] == TRACKER + 0xC8 and m.regs[x.RSI] == HASH_VALUE, "lookup arguments")
        probe = m.regs[x.RDX]
        require(self.key(m.memory.read(probe, 8)) == key(0x77), "lookup key")
        self.trace.append("find")
        m.regs[x.RAX] = ROW if self.kind else 0

    def on_entry(self, m):
        entry = m.regs[x.RDI]
        occupied = m.memory.read(entry, 8) == 0
        require(occupied == bool(self.kind), "entry occupancy %s" % occupied)
        if occupied:
            require(m.memory.read(entry + 0x10, 8) == ROW, "occupied entry row")
        else:
            require(m.memory.read(entry + 0x08, 8) == TRACKER + 0xB0, "vacant entry map")
            require(m.memory.read(entry + 0x10, 8) == HASH_VALUE, "vacant entry hash")
            require(m.memory.bytes_at(entry + 0x18, 20) == key(0x77), "vacant entry key")
            m.memory.put_bytes(ROW, bytes(0x200))
            m.memory.write(ROW + 0x88, 8, 8)  # an empty deque: dangling buffer, capacity, head, length 0
        self.trace.append("entry:occupied" if occupied else "entry:vacant")
        m.regs[x.RAX] = ROW

    def on_memcmp(self, m):
        require(m.regs[x.RDX] & x.MASK[4] == 0x14, "memcmp length")
        one, two = self.key(m.regs[x.RDI]), self.key(m.regs[x.RSI])
        diff = next((a - b for a, b in zip(one, two) if a != b), 0)
        m.regs[x.RAX] = diff & x.MASK[4]

    def on_memmove(self, m):
        dst, src, count = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        m.memory.put_bytes(dst, m.memory.bytes_at(src, count))
        m.regs[x.RAX] = dst

    def on_insert(self, m):
        require(m.regs[x.RDI] == ROW + 0x80, "insert map")
        index, item = m.regs[x.RSI], m.regs[x.RDX]
        rows = self.ring()
        require(0 <= index <= len(rows), "insert index %d" % index)
        k = m.memory.bytes_at(item, 20)
        fee = m.memory.read(item + 0x18, 8)
        require(fee == self.fee and k == self.builder, "insert item")
        self.trace.append("insert@%d" % index)
        rows.insert(index, (k, fee))
        self.write_ring(rows, 0, 3)

    def on_tree_remove(self, m):
        require(m.regs[x.RDI] == ROW + 0x88, "tree removal map")
        k = self.key(m.regs[x.RSI])
        self.trace.append("tree-remove")
        if k in self.tree:
            del self.tree[k]
            m.memory.write(ROW + 0x98, 8, len(self.tree))

    def run(self):
        args = {x.RDI: OUT, x.RSI: TRACKER, x.RDX: USER_AT, x.RCX: BUILDER_AT, x.R8: self.fee}
        require(self.m.run(START, args) == OUT, "returns the output pointer")
        mem = self.m.memory
        result = {"status": mem.read(OUT, 2), "trace": tuple(self.trace)}
        header = mem.read(ROW + 0x80, 8)
        if header == TREE:
            result["rows"] = tuple(sorted(self.tree.items()))
            result["length"] = mem.read(ROW + 0x98, 8)
        else:
            result["rows"] = tuple(self.ring())
            result["length"] = mem.read(ROW + 0x98, 8)
        result["row_exists"] = bool(self.kind) or "entry:vacant" in self.trace
        return result


def expected(case_):
    """The Rust model's semantics (`approve_builder_fee_capped`): zero fee removes without a count
    test; a nonzero fee over ten approvals is refused; otherwise insert or replace, status 0x1a2.
    The zero test is on the raw word, so -0.0 and NaN bits are nonzero fees."""
    _, kind, rows, builder, fee, *_ = case_
    table = dict(rows)
    require(len(table) == len(rows), "duplicate builder rows")
    if fee == 0:
        table.pop(builder, None)
        status = OK
    elif len(table) > 10:
        status = TOO_MANY
    else:
        table[builder] = fee
        status = OK
    return status, tuple(sorted(table.items()))


def trace_of(case_):
    _, kind, rows, builder, fee, *_ = case_
    trace = ["hash", "find", "entry:occupied" if kind else "entry:vacant"]
    present = builder in dict(rows)
    if fee != 0 and len(rows) > 10:
        return tuple(trace)
    if kind == "tree":
        return tuple(trace) + (("tree-remove",) if fee == 0 else ())
    if fee == 0 or present:
        return tuple(trace)
    return tuple(trace) + ("insert@%d" % sum(1 for k, _ in sorted(rows) if k < builder),)


def run_cases(image, patches=None):
    out = []
    for case_ in CASES:
        run = Run(image, case_, patches)
        try:
            result = run.run()
        except (x.Halt, ValueError, x.EvidenceError) as error:
            result = ("stopped", str(error))
        out.append((result, frozenset(run.m.seen)))
    return out


def check_case(case_, result):
    label = case_[0]
    require(isinstance(result, dict), "%s: %s" % (label, result))
    status, rows = expected(case_)
    require(result["status"] == status, "%s: status %#x" % (label, result["status"]))
    require(result["rows"] == rows, "%s: rows %r" % (label, result["rows"]))
    require(result["length"] == len(rows), "%s: length %d" % (label, result["length"]))
    require(result["trace"] == trace_of(case_), "%s: trace %r vs %r" % (label, result["trace"], trace_of(case_)))
    require(result["row_exists"], "%s: user row" % label)


def static_facts(image):
    facts = []
    require(image.exact_fde(START) == (START, END), "approve_builder_fee FDE")
    facts.append("FDE %#x..%#x (%d B)" % (START, END, END - START))
    for va, name in ((SEARCH, "deque search"), (SLIDE, "deque slide")):
        facts.append("%s %#x is a full FDE %#x..%#x (interpreted as target code)" % ((name, va) + image.exact_fde(va)))
    relative = image.relative()
    facts.append("slots %#x, %#x resolve outside .rela.dyn RELATIVE entries (GLOB_DAT memcmp / memmove): %s" % (
        SLOT_MEMCMP, SLOT_MEMMOVE, SLOT_MEMCMP not in relative and SLOT_MEMMOVE not in relative))
    require(SLOT_MEMCMP not in relative and SLOT_MEMMOVE not in relative, "memcmp/memmove slots are symbol relocations")
    return facts


def tsv(results):
    lines = ["# RE-004-node115-approve-builder-fee-emulation-115: node #115 approve_builder_fee 0x3c1a510 interpreted by verify.py",
             "# case: label, user row (-, deque, tree), rows (key:fee hex;...), builder, raw fee (hex), status, rows after (key:fee hex;...)"]
    fmt = lambda rows: ";".join("%s:%x" % (k.hex(), f) for k, f in rows) or "none"  # noqa: E731
    for case_, (result, _) in zip(CASES, results):
        label, kind, rows, builder, fee, head, spare = case_
        lines.append("\t".join(["case", label, kind or "-", fmt(rows), builder.hex(), "%x" % fee, "%x" % result["status"],
                                fmt(result["rows"])]))
    return "\n".join(lines) + "\n"


def check(write=False):
    image = x.load_image(x.BINARY, SHA)
    facts = static_facts(image)
    results = run_cases(image)
    for case_, (result, _) in zip(CASES, results):
        check_case(case_, result)
    seen = set().union(*(s for _, s in results))
    body = x.decode_range(image, START, END)
    base = [r for r, _ in results]
    detected = []
    for address, original, replacement, label in CONTROLS:
        require(raw(image, address, 1)[0] == original, "control byte %#x is %#x" % (address, raw(image, address, 1)[0]))
        mutated = [r for r, _ in run_cases(image, {address: replacement})]
        require(mutated != base, "control not detected: %s at %#x" % (label, address))
        detected.append("%#x %s" % (address, label))
    text = tsv(results)
    path = HERE / "cases.tsv"
    if write:
        path.write_text(text)
    require(path.read_text() == text, "cases.tsv differs from the interpreted cases")
    statuses = {}
    for result, _ in results:
        statuses["%#x" % result["status"]] = statuses.get("%#x" % result["status"], 0) + 1
    return {
        "target_sha256": SHA,
        "function": "%#x..%#x" % (START, END),
        "instructions": len(body),
        "interpreted_instructions": sum(row.va in seen for row in body),
        "cases": len(CASES),
        "statuses": statuses,
        "controls_detected": "%d of %d" % (len(detected), len(CONTROLS)),
        "controls": detected,
        "static_facts": facts,
        "cases_tsv_sha256": hashlib.sha256(text.encode()).hexdigest(),
    }


if __name__ == "__main__":
    print(json.dumps(check("--write" in sys.argv[1:]), indent=1))
