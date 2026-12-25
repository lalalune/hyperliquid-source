#!/usr/bin/env python3
"""Level-map key of node #115 book halves: run small cases through target code.

Interprets #115 machine code offline with tools/x86_115.py (the binary is never
executed natively). Four groups of cases, each printed as one line:

  insert  0x5911890 Book insert: key computed from the order price and side byte
  read    0x33ed210 rmp any_num with the NonZero<i64> visitor (level-map key reader)
  best    0x22f6600 / 0x22f6370 best price of both sides (first key, magnitude)
  sort    0x53e67a0 insertion sort of 136-byte rows used by L1Map::from_unique_rows

    python3 emulate.py            print every case (the raw log)
    python3 emulate.py --vectors  also write vectors.tsv for the Rust test
    python3 emulate.py --self-test  print, then patch three instructions and
                                  require each patch to change some case
"""

import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as X  # noqa: E402

U = (1 << 64) - 1
H = X.HEAP_BASE


def s64(v):
    v &= U
    return v - (1 << 64) if v >> 63 else v


class Stop(Exception):
    pass


class Panic(Exception):
    pass


def machine(image, patches=None):
    m = X.Machine(image, patches)
    return m


# ---------------------------------------------------------------- insert
INSERT = (0x5911890, 0x5911b30)
# The first call after the key: the level-map entry lookup of each copy.
ENTRY_CALL = {0x5911890: 0x4DC42F0, 0x5911B30: 0x4DC52B0}
UNWRAP_SLOT = 0x64df6a0  # GOT slot of core::result::unwrap_failed (0x1680c30)


def insert_key(image, fn, px, side, patches=None):
    """Return ('key', half_offset, key) or ('panic', file, line, col)."""
    m = machine(image, patches)
    m.memory.reset()
    book, order = H + 0x1000, H + 0x4000
    m.memory.write(order + 0xB0, 8, px)
    m.memory.write(order + 0xD2, 1, side)
    found = {}

    def entry(mm):
        found["half"] = mm.regs[X.RSI] - book
        found["key"] = s64(mm.regs[X.RDX])
        raise Stop

    def unwrap(mm):
        rel = image.relative()
        found["loc"] = image.location(mm.regs[X.R8], rel)
        raise Panic

    m.calls[ENTRY_CALL[fn]] = entry
    m.memory.statics[UNWRAP_SLOT] = 0x1680C30
    m.slots[0x1680C30] = unwrap
    try:
        m.run(fn, {X.RDI: book, X.RSI: order, X.RDX: H + 0x8000, X.RCX: H + 0x9000})
    except Stop:
        return ("key", found["half"], found["key"])
    except Panic:
        return ("panic",) + tuple(found["loc"])
    raise AssertionError("insert returned without reaching the lookup")


# ---------------------------------------------------------------- read
READ = 0x33ed210
READ_STUBS = {
    0x3816DF0: "visit_f32",
    0x3822010: "visit_f64",
    0x37E2600: "visit_unit",
    0x37D3AC0: "visit_bool",
    0x3046740: "invalid_value",
}
UNEXPECTED = {0: "Bool", 1: "Unsigned", 2: "Signed"}


def marker(first):
    """(kind, data) as the level-map reader 0x5990340 computes them at +0xf9..+0x153."""
    if first < 0x80:
        return 0, first
    if first < 0x90:
        return 0x80, first & 0xF
    if first < 0xA0:
        return 0x90, first & 0xF
    if first < 0xE0:
        return (0xA0 if first < 0xC0 else first), first & 0x1F
    return 0xE0, first


def read_key(image, wire, patches=None):
    m = machine(image, patches)
    m.memory.reset()
    out, rd, buf = H + 0x100, H + 0x200, H + 0x1000
    kind, data = marker(wire[0])
    rest = bytes(wire[1:])
    m.memory.put_bytes(buf, rest + b"\0" * 16)
    m.memory.write(rd + 0x10, 8, buf)
    m.memory.write(rd + 0x18, 8, len(rest))
    m.memory.write(out, 16, 0)
    seen = {}

    def stub(name):
        def hook(mm):
            seen["name"] = name
            if name == "invalid_value":
                unexpected = mm.memory.read(mm.regs[X.RDX], 8)
                seen["unexpected"] = (mm.memory.read(unexpected, 1), mm.memory.read(unexpected + 8, 8))
                expected = mm.memory.read(mm.regs[X.RDX] + 0x10, 8)
                seen["expected_vtable"] = mm.memory.read(expected + 8, 8)
            mm.memory.write(mm.regs[X.RDI], 1, 0xEE)
            mm.regs[X.RAX] = mm.regs[X.RDI]
        return hook

    for va, name in READ_STUBS.items():
        m.calls[va] = stub(name)
    m.run(READ, {X.RDI: out, X.RSI: rd, X.RDX: kind, X.RCX: data})
    tag = m.memory.read(out, 1)
    used = len(rest) - m.memory.read(rd + 0x18, 8)
    if tag == 9:
        return ("ok", s64(m.memory.read(out + 8, 8)), used)
    if tag == 1:
        return ("eof", used)
    if tag == 2:
        return ("not-a-number", m.memory.read(out + 1, 1), used)
    if tag == 0xEE:
        if seen["name"] == "invalid_value":
            k, v = seen["unexpected"]
            return ("refused", "%s(%d)" % (UNEXPECTED.get(k, k), v), "expected-vtable=%#x" % seen["expected_vtable"], used)
        return ("refused", seen["name"], used)
    raise AssertionError("tag %d" % tag)


READ_CASES = [
    "00", "01", "7f", "ff", "e0",
    "cc00", "cc01", "ccff",
    "cd0000", "cdffff",
    "ce00000000", "ceffffffff",
    "cf0000000000000000", "cf0000000000000001", "cf7fffffffffffffff",
    "cf8000000000000000", "cfffffffffffffffff",
    "d000", "d07f", "d080", "d0ff",
    "d10000", "d18000",
    "d200000000", "d280000000",
    "d30000000000000000", "d38000000000000000", "d37fffffffffffffff", "d3ffffffffffffffff",
    "d3ffff", "cf01", "cc",
    "ca3f800000", "cb3ff0000000000000", "c0", "c2", "c3",
    "a161", "c40161", "9101", "8101",
]


# ---------------------------------------------------------------- best
BEST = (0x22f6600, 0x22f6370)
ROW = 0x88
NIL = 1 << 63


def put_half(m, at, form, keys, cap=None, head=0, region=0):
    """Write one 32-byte half: ('small', ring of 136-byte rows) or ('large', one leaf)."""
    base = H + 0x10000 + region * 0x10000
    if form == "small":
        cap = cap or max(len(keys), 1)
        for i, k in enumerate(keys):
            slot = (head + i) % cap
            m.memory.write(base + slot * ROW, 8, k)
        m.memory.write(at, 8, cap)
        m.memory.write(at + 8, 8, base)
        m.memory.write(at + 0x10, 8, head)
        m.memory.write(at + 0x18, 8, len(keys))
    else:
        m.memory.write(base + 0x580, 8, 0)  # parent
        for i, k in enumerate(keys):
            m.memory.write(base + 0x588 + 8 * i, 8, k)
        m.memory.write(base + 0x5E2, 2, len(keys))
        m.memory.write(at, 8, NIL)
        m.memory.write(at + 8, 8, base if keys else 0)
        m.memory.write(at + 0x10, 8, 0)
        m.memory.write(at + 0x18, 8, len(keys))


def best(image, fn, side0, side1, patches=None):
    m = machine(image, patches)
    m.memory.reset()
    m.real = frozenset({0x2389AF0, 0x37C5DD0, 0x5138500})
    out, halves = H + 0x100, H + 0x200
    put_half(m, halves, *side0, region=0)
    put_half(m, halves + 0x20, *side1, region=1)
    m.run(fn, {X.RDI: out, X.RSI: halves})
    return (m.memory.read(out, 8), m.memory.read(out + 8, 8))


def half(form, keys, cap=None, head=0):
    return (form, [k & U for k in keys], cap, head)


BEST_CASES = [
    ("bids 105,100,99 / asks 101,102", half("small", [-105, -100, -99]), half("small", [101, 102])),
    ("empty / asks 7", half("small", []), half("small", [7])),
    ("bids 3 / empty", half("small", [-3]), half("small", [])),
    ("wrapped ring head 3 cap 4", half("small", [-50, -40, -30], cap=4, head=3), half("small", [60, 70], cap=4, head=3)),
    ("i64 limits", half("small", [-(2**63)]), half("small", [2**63 - 1])),
    ("-(i64::MAX) / 1", half("small", [-(2**63 - 1)]), half("small", [1])),
    ("tree leaf bids 9,8 / tree asks 10,11", half("large", [-9, -8]), half("large", [10, 11])),
    ("tree empty / tree i64::MIN", half("large", []), half("large", [-(2**63)])),
    ("zero key (not decodable)", half("small", [0]), half("small", [0, 5])),
]


# ---------------------------------------------------------------- sort
SORT = 0x53e67a0
MEMCPY_SLOT = 0x64DF508
MEMCPY = 0x7F0000000


def sort_rows(image, keys, patches=None):
    m = machine(image, patches)
    m.memory.reset()
    v = H + 0x20000
    for i, k in enumerate(keys):
        m.memory.write(v + i * ROW, 8, k & U)
        m.memory.write(v + i * ROW + 8, 8, 0x1000 + i)  # row identity
        m.memory.write(v + i * ROW + 0x80, 8, 0x2000 + i)  # last word of the row

    def memcpy(mm):
        mm.memory.copy(mm.regs[X.RDI], mm.regs[X.RSI], mm.regs[X.RDX])
        mm.regs[X.RAX] = mm.regs[X.RDI]

    m.memory.statics[MEMCPY_SLOT] = MEMCPY
    m.slots[MEMCPY] = memcpy
    m.run(SORT, {X.RDI: v, X.RSI: len(keys), X.RDX: 1})
    rows = []
    for i in range(len(keys)):
        k = s64(m.memory.read(v + i * ROW, 8))
        a = m.memory.read(v + i * ROW + 8, 8) - 0x1000
        b = m.memory.read(v + i * ROW + 0x80, 8) - 0x2000
        assert a == b, "row torn"
        rows.append((k, a))
    return rows


SORT_CASES = [
    [3, -5, -(2**63), 2**63 - 1, -1, 1, 2**62, -(2**62)],
    [-100, -105, -99, -101],
    [101, 100, 102, 99],
    [7, -7, 7, -7],
]


# ---------------------------------------------------------------- driver
PX_CASES = [1, 99, 100, 105, 2**62, 2**63 - 1, 2**63, U]


def run_all(image, patches=None, out=print, vectors=None):
    for fn in INSERT:
        for side in (0, 1):
            for px in PX_CASES:
                r = insert_key(image, fn, px, side, patches)
                out("insert %#x side=%d px=%d -> %s" % (fn, side, px, " ".join(map(str, r))))
                if vectors is not None and fn == INSERT[0]:
                    if r[0] == "key":
                        vectors.append(("insert", side, px, r[1], r[2]))
                    else:
                        vectors.append(("insert", side, px, "panic", "%s:%d:%d" % r[1:]))
    for hexwire in READ_CASES:
        r = read_key(image, bytes.fromhex(hexwire), patches)
        out("read %s -> %s" % (hexwire, " ".join(map(str, r))))
        if vectors is not None:
            vectors.append(("read", hexwire, r[0], r[1] if r[0] == "ok" else "-", r[-1]))
    for fn in BEST:
        for name, a, b in BEST_CASES:
            r = best(image, fn, a, b, patches)
            out("best %#x %s -> %d %d" % (fn, name.replace(" ", "_"), r[0], r[1]))
            if vectors is not None and fn == BEST[0]:
                vectors.append(("best", ",".join(str(s64(k)) for k in a[1]) or "-",
                                ",".join(str(s64(k)) for k in b[1]) or "-", r[0], r[1]))
    for keys in SORT_CASES:
        r = sort_rows(image, keys, patches)
        out("sort %s -> %s" % (",".join(map(str, keys)), " ".join("%d#%d" % kv for kv in r)))
        if vectors is not None:
            vectors.append(("sort", ",".join(map(str, keys)), ",".join(str(k) for k, _ in r),
                            ",".join(str(i) for _, i in r), "-"))


# Each control flips one instruction; every one must change at least one case.
CONTROLS = [
    # 0x59118ea cmovne rdx, rax (48 0f 45 d0) -> cmove: the negated side swaps.
    ("insert side select cmovne->cmove", {0x59118EC: 0x44}),
    # 0x53e6879 jge (7d) -> jae (73): unsigned row order.
    ("sort signed jge->jae", {0x53E6879: 0x73}),
    # 0x22f6726 cmovs r12, rax (4c 0f 48 e0) -> cmovns: the magnitude flips sign.
    ("best magnitude cmovs->cmovns", {0x22F6728: 0x49}),
    # 0x33ed435 je (0f 84) -> jne (0f 85) on the int8 zero test.
    ("read int8 zero test je->jne", {0x33ED436: 0x85}),
]


def main(argv):
    image = X.load_image()
    lines = []
    vectors = [] if "--vectors" in argv else None
    run_all(image, out=lines.append, vectors=vectors)
    for line in lines:
        print(line)
    if vectors is not None:
        with open(HERE / "vectors.tsv", "w") as f:
            f.write("# group\tA\tB\tC\tD  (written by emulate.py --vectors from #115 a6e2897c...)\n")
            for row in vectors:
                f.write("\t".join(map(str, row)) + "\n")
    if "--self-test" in argv:
        for name, patch in CONTROLS:
            got = []
            try:
                run_all(image, patch, out=got.append)
            except (X.Halt, AssertionError) as e:
                got.append("halt %s" % e)
            changed = sum(1 for a, b in zip(lines, got) if a != b) + abs(len(lines) - len(got))
            print("control %s: %d case lines changed -> %s" % (name, changed, "rejected" if changed else "NOT DETECTED"))
            if not changed:
                return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
