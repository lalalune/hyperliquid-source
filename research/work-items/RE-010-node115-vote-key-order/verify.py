#!/usr/bin/env python3
"""RE-010 #3924: node #115 vote-key order 0x452b0a0, the key compare of the l1 vote tracker map.

Static only. The pinned ELF is read and its instructions are interpreted by tools/x86_115.py; it is never executed.
This re-derives every claim of README.md:

* exact FDE extents of 0x452b0a0 and of the interpreted callees 0x458b180 and 0x4505080, the two jump tables
  0x7d3764 (outer variant, 7 entries) and 0x7d3780 (OutcomeDeployOperation kind, 13 entries), the witness
  instructions, and the call convention of the compact-row search 0x4555d80;
* pairs.tsv: 0x452b0a0 is run on every ordered pair of the votes in votes.tsv (rdi = b, rsi = a, so the returned
  byte is a.cmp(b)); each result must equal the Python mirror `model` (declaration order of
  ValidatorL1VoteAction and its fields). The map/set/template compares 0x3d1af20, 0x3d1b7a0, 0x38ff720, 0x457d640
  and 0x4545280 are not interpreted: entering one ends the pair as `unmodelled:<va>`, and the model must predict
  exactly that (the two votes agree on every field before it);
* corruption controls: each patched byte must change the table.

Without --write the derived tables must equal votes.tsv and pairs.tsv byte for byte; --write regenerates them.
Standard library only.

    python3 research/work-items/RE-010-node115-vote-key-order/verify.py [--write]
"""

import argparse
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (  # noqa: E402
    EvidenceError, HEAP_BASE, RAX, RDI, RDX, RSI, SHA256, Halt, Machine, load_image,
)

VOTES, PAIRS = HERE / "votes.tsv", HERE / "pairs.tsv"
START, SIZE = 0x452B0A0, 2603
REAL = {0x452B0A0: 2603, 0x458B180: 265, 0x4505080: 94}
# Not interpreted: entering one of these ends the pair.
GUARDS = {
    0x3D1AF20: "L1Map<Text, Text> compare",
    0x3D1B7A0: "keyword-to-hint map compare",
    0x38FF720: "BTreeSet<OutcomeSettlement> compare",
    0x457D640: "Template compare",
    0x4545280: "Vec<TemplateInstance> compare",
}
OUTER_TABLE, KIND_TABLE = 0x7D3764, 0x7D3780
OUTER_TARGETS = [0x452B24B, 0x452B1B6, 0x452B153, 0x452B0FE, 0x452B0FE, 0x452B1F3, 0x452B286]
KIND_TARGETS = [0x452B69B, 0x452B6C2, 0x452B4C7, 0x452B63D, 0x452B232, 0x452B47A, 0x452B232, 0x452B4A0,
                0x452B8BA, 0x452B406, 0x452B877, 0x452B330, 0x452B370]
MEMCMP = 0x64DFB50
WITNESS = {
    0x452B0B4: "48b9f3ffffffffffff7f",   # movabs $0x7ffffffffffffff3, %rcx (niche base - 1 of D)
    0x452B0C2: "488d4119",               # lea 0x19(%rcx), %rax: last dataful word 0x800000000000000c
    0x452B0C9: "41ba05000000",           # mov $5, %r10d: dataful words are variant 5 (O)
    0x452B0E1: "4d39d9",                 # cmp %r11, %r9: variant of rsi against variant of rdi
    0x452B1F7: "4989d1",                 # O: kind = word ^ i64::MIN ...
    0x452B200: "b808000000",             # ... or 8 for a word below i64::MIN
    0x452B1B9: "488d4609",               # Q: user at +9 first
    0x452B1E6: "410fb64608",             # Q: then the flag at +8
    0x452B13E: "410fb64620",             # P, G: flag at +0x20 after the text
    0x452B286: "488b4e08",               # E: token u64 at +8 first
    0x452B291: "0f97c0",                 # E: unsigned (seta)
    0x452B3B9: "0fb653ff",               # SetSubDeployers: element byte +1 (variant) first
    0x452B3ED: "0fb643fe",               # ... then the user, then byte +0 (allowed)
    0x452B926: "4d39e7",                 # SetSubDeployers: element count last
    0x458B185: "488b4f60",               # OutcomeArgs: quote token +0x60 first
    0x4555E46: "4c89f7",                 # compact-row search: rdi = searched key ...
    0x4555E4E: "3c01",                   # ... Greater (row > key) keeps the lower half
}
MIN = 1 << 63
NICHE = 0x800000000000000D
OUTER = "DQCPGOE"


def addr(spec):
    """a0 = 20 zero bytes, a1 = zeros then 01, a2 = 01 then zeros, a3 = 20 x ff."""
    return {"a0": bytes(20), "a1": bytes(19) + b"\x01", "a2": b"\x01" + bytes(19), "a3": b"\xff" * 20}[spec]


def text(spec):
    return b"" if spec == "-" else bytes.fromhex(spec)


def t(s):
    """Text literal for the vote table: hex, '-' for empty."""
    return s.hex() if s else "-"


def pairs_spec(spec):
    if spec == "[]":
        return []
    return [tuple(text(x) for x in item.split("/")) for item in spec.split(",")]


def subs_spec(spec):
    if spec == "[]":
        return []
    out = []
    for item in spec.split(","):
        v, a, allowed = item.split("/")
        out.append((int(v), addr(a), int(allowed)))
    return out


# name, spec (space separated; texts as hex, '-' empty; addresses a0..a3; numbers decimal).
VOTE_LIST = []


def vote(name, spec):
    VOTE_LIST.append((name, spec))


AB, A_, B_ = b"ab".hex(), b"a".hex(), b"b".hex()
for n, s in (("D_empty", "-"), ("D_a", A_), ("D_ab", AB), ("D_b", B_), ("D_ff", "ff")):
    vote(n, "D " + s)
for n, s in (("Q_a1_0", "a1 0"), ("Q_a1_1", "a1 1"), ("Q_a2_0", "a2 0"), ("Q_a0_1", "a0 1")):
    vote(n, "Q " + s)
for n, s in (("C_A_a2", "41 a2"), ("C_A_a1", "41 a1"), ("C_AB_a0", "4142 a0"), ("C_B_a0", "42 a0")):
    vote(n, "C " + s)
for k in "PG":
    for n, s in (("a_1", A_ + " 1"), ("a_0", A_ + " 0"), ("ab_0", AB + " 0"), ("empty_1", "- 1")):
        vote("%s_%s" % (k, n), "%s %s" % (k, s))
for n, s in (("E_1", "1 a0 a0 a0 a0"), ("E_top", "%d a0 a0 a0 a0" % MIN), ("E_rebalance", "1 a0 a0 a0 a1"),
             ("E_technical", "1 a1 a0 a0 a0"), ("E_treasury", "1 a0 a1 a0 a0"), ("E_evm", "1 a0 a0 a1 a0"),
             ("E_max_technical", "%d a3 a0 a0 a0" % (MIN - 1))):
    vote(n, "E " + s)
# O kinds (OutcomeDeployOperation, declaration order 0..12).
vote("O0_base", "O0 1 6e 64 61 62")
vote("O0_side_b", "O0 1 6e 64 61 63")
vote("O0_quote0", "O0 0 7a 7a 7a 7a")
vote("O0_desc_empty", "O0 1 6e - 61 62")
vote("O1_base", "O1 1 71 64 66 67 []")
vote("O1_one", "O1 1 71 64 66 67 61/62")
vote("O1_one_c", "O1 1 71 64 66 67 61/63")
vote("O1_two", "O1 1 71 64 66 67 61/62,61/62")
vote("O1_quote0", "O1 0 7a 7a 7a 7a []")
vote("O1_fallback", "O1 1 71 64 66 68 []")
vote("O2_base", "O2 5 31 32 33 34 35 36")
vote("O2_fraction", "O2 5 30 32 33 34 35 36")
vote("O2_name", "O2 5 31 32 39 34 35 36")
vote("O2_side_b", "O2 5 31 32 33 34 35 -")
vote("O2_outcome", "O2 4 39 39 39 39 39 39")
vote("O3_q1", "O3 1 6e 64")
vote("O3_q2", "O3 2 6e 64")
vote("O3_q1_e", "O3 1 6e 65")
vote("O4_1_x", "O4 1 78")
vote("O4_2_a", "O4 2 61")
vote("O4_1_y", "O4 1 79")
vote("O5_base", "O5 1 1 6e 64 61 62")
vote("O5_q0", "O5 0 1 6e 64 61 62")
vote("O5_quote2", "O5 1 2 6e 64 61 62")
vote("O5_side_b", "O5 1 1 6e 64 61 63")
vote("O6_1_x", "O6 1 78")
vote("O6_0_z", "O6 0 7a")
vote("O7", "O7 74")
vote("O8", "O8 74")
vote("O9_i1", "O9 6931 66")
vote("O9_i2", "O9 6932 66")
vote("O10_i1", "O10 6931 66")
vote("O10_i0", "O10 6930 66")
vote("O11_q1_i1", "O11 1 6931")
vote("O11_q1_i2", "O11 1 6932")
vote("O11_q0_i9", "O11 0 6939")
vote("O12_empty", "O12 []")
vote("O12_v0_a0_0", "O12 0/a0/0")
vote("O12_v0_a0_1", "O12 0/a0/1")
vote("O12_v1_a0_0", "O12 1/a0/0")
vote("O12_v0_a1_0", "O12 0/a1/0")
vote("O12_two", "O12 0/a0/0,0/a0/0")
vote("O12_two_user", "O12 0/a0/0,0/a1/0")
vote("O12_two_allowed", "O12 0/a0/0,0/a0/1")


class Unmodelled(Exception):
    pass


U = object()  # a field whose compare is not interpreted


def model_key(spec):
    """Python mirror: the declaration-order key of the vote (derive(Ord)), U for a not-interpreted field."""
    f = spec.split()
    k = f[0]
    if k == "D":
        return (0, text(f[1]))
    if k == "Q":
        return (1, addr(f[1]), int(f[2]))
    if k == "C":
        return (2, text(f[1]), addr(f[2]))
    if k in "PG":
        return (OUTER.index(k), text(f[1]), int(f[2]))
    if k == "E":
        return (6, int(f[1])) + tuple(addr(x) for x in f[2:6])
    kind = int(k[1:])
    head = (5, kind)
    if kind == 0:
        return head + (int(f[1]),) + tuple(text(x) for x in f[2:6])
    if kind == 1:
        return head + (int(f[1]),) + tuple(text(x) for x in f[2:6]) + (pairs_spec(f[6]),)
    if kind == 2:
        return head + (int(f[1]),) + tuple(text(x) for x in f[2:8])
    if kind == 3:
        return head + (int(f[1]), U)
    if kind in (4, 6):
        return head + (int(f[1]), text(f[2]))
    if kind == 5:
        return head + (int(f[1]), int(f[2])) + tuple(text(x) for x in f[3:7])
    if kind in (7, 8):
        return head + (U,)
    if kind in (9, 10):
        return head + (text(f[1]), U)
    if kind == 11:
        return head + (int(f[1]), text(f[2]), U)
    if kind == 12:
        return head + ([(v, a, al) for v, a, al in subs_spec(f[1])],)
    raise ValueError(spec)


def model(a, b):
    """a.cmp(b) by the mirror: -1 / 0 / 1, or 'unmodelled' when the first differing field is not interpreted."""
    for x, y in zip(model_key(a), model_key(b)):
        if x is U or y is U:
            return "unmodelled"
        if x != y:
            return -1 if x < y else 1
    return 0


class Heap:
    def __init__(self, m, base):
        self.m = m
        self.at = base

    def take(self, size, fill=0x5A):
        at = self.at
        self.at += (size + 0xF) & ~0xF
        self.m.memory.put_bytes(at, bytes([fill]) * max(size, 1))
        return at


def put_string(heap, rec, off, s):
    """Rust String {cap, ptr, len} at rec+off; the bytes on the heap (dangling 1 when empty)."""
    ptr = 1
    if s:
        ptr = heap.take(len(s), 0)
        heap.m.memory.put_bytes(ptr, s)
    struct.pack_into("<QQQ", rec, off, len(s), ptr, len(s))


def build(heap, spec):
    """The 0xb0-byte in-memory vote (layout read from 0x452b0a0 and 0x458b180)."""
    f = spec.split()
    k = f[0]
    r = bytearray([0xC5]) * 0xB0
    if k in OUTER and k != "O":
        struct.pack_into("<Q", r, 0, NICHE + OUTER.index(k))
    if k == "D":
        put_string(heap, r, 8, text(f[1]))
    elif k == "Q":
        r[8] = int(f[2])
        r[9:0x1D] = addr(f[1])
    elif k == "C":
        put_string(heap, r, 8, text(f[1]))
        r[0x20:0x34] = addr(f[2])
    elif k in "PG":
        put_string(heap, r, 8, text(f[1]))
        r[0x20] = int(f[2])
    elif k == "E":
        struct.pack_into("<Q", r, 8, int(f[1]))
        for i, a in enumerate(f[2:6]):
            r[0x10 + 0x14 * i:0x24 + 0x14 * i] = addr(a)
    else:
        kind = int(k[1:])
        struct.pack_into("<Q", r, 0, MIN + kind)

        def args(base, quote, texts):
            for i, s in enumerate(texts):
                put_string(heap, r, base + 0x18 * i, text(s))
            struct.pack_into("<Q", r, base + 0x60, quote)

        if kind == 0:
            args(8, int(f[1]), f[2:6])
        elif kind == 1:
            struct.pack_into("<Q", r, 0x80, int(f[1]))
            for i, s in enumerate(f[2:6]):
                put_string(heap, r, 8 + 0x18 * i, text(s))
            items = pairs_spec(f[6])
            buf = heap.take(0x30 * max(1, len(items)), 0x6B)
            for i, (x, y) in enumerate(items):
                e = bytearray(0x30)
                put_string(heap, e, 0, x)
                put_string(heap, e, 0x18, y)
                heap.m.memory.put_bytes(buf + 0x30 * i, bytes(e))
            struct.pack_into("<QQQ", r, 0x68, len(items), buf if items else 8, len(items))
        elif kind == 2:
            struct.pack_into("<Q", r, 0x98, int(f[1]))
            for i, s in enumerate(f[2:8]):
                put_string(heap, r, 8 + 0x18 * i, text(s))
        elif kind == 3:
            put_string(heap, r, 8, text(f[2]))
            put_string(heap, r, 0x20, text(f[3]))
            struct.pack_into("<QQQQ", r, 0x38, int(f[1]), 0, 0, 0)   # question, empty BTreeSet
        elif kind in (4, 6):
            put_string(heap, r, 8, text(f[2]))
            struct.pack_into("<Q", r, 0x20, int(f[1]))
        elif kind == 5:
            args(8, int(f[2]), f[3:7])
            struct.pack_into("<Q", r, 0x70, int(f[1]))
        elif kind == 7:
            put_string(heap, r, 8, text(f[1]))
        elif kind == 8:
            put_string(heap, r, 0, text(f[1]))                        # Template id: its cap is the word
        elif kind in (9, 10):
            put_string(heap, r, 8, text(f[1]))
            put_string(heap, r, 0x20, text(f[2]))
            struct.pack_into("<QQQQ", r, 0x38, 0, 8, 0, 0)            # empty compact L1Map
            if kind == 10:
                struct.pack_into("<QQQ", r, 0x58, 0, 8, 0)
        elif kind == 11:
            put_string(heap, r, 8, text(f[2]))
            struct.pack_into("<QQQQ", r, 0x20, 0, 8, 0, 0)
            struct.pack_into("<Q", r, 0x40, int(f[1]))
        elif kind == 12:
            items = subs_spec(f[1])
            buf = heap.take(0x16 * max(1, len(items)), 0x6B)
            for i, (v, a, allowed) in enumerate(items):
                heap.m.memory.put_bytes(buf + 0x16 * i, bytes([allowed, v]) + a)
            struct.pack_into("<QQQ", r, 8, len(items), buf if items else 1, len(items))
    return bytes(r)


class Guarded(Machine):
    def step(self, row):
        if row.va in GUARDS:
            raise Unmodelled(row.va)
        return super().step(row)


def table(image, patches=None):
    m = Guarded(image, patches)
    m.memory.reset()
    m.step_limit = 200000
    heap = Heap(m, HEAP_BASE + 0x100000)
    stub = 0x7700000000 + MEMCMP
    m.memory.statics[MEMCMP] = stub

    def memcmp(mm):
        n = mm.regs[RDX]
        if n == 0:                                   # empty texts keep the dangling pointer 1
            mm.regs[RAX] = 0
            return
        a, b = m.memory.bytes_at(mm.regs[RDI], n), m.memory.bytes_at(mm.regs[RSI], n)
        mm.regs[RAX] = 0 if a == b else (1 if a > b else (1 << 64) - 1)

    m.slots = {stub: memcmp}
    m.real = frozenset(set(REAL) | set(GUARDS))
    at = {}
    for i, (name, spec) in enumerate(VOTE_LIST):
        rec = HEAP_BASE + 0xC0 * i
        m.memory.put_bytes(rec, build(heap, spec))
        at[name] = rec
    rows = ["a\tb\tcmp"]
    for a, _ in VOTE_LIST:
        for b, _ in VOTE_LIST:
            try:
                al = m.run(START, {RDI: at[b], RSI: at[a]}) & 0xFF
                res = {0: "0", 1: "1", 0xFF: "-1"}.get(al, "byte:%#x" % al)
            except Unmodelled as u:
                res = "unmodelled:%#x" % u.args[0]
            except (Halt, EvidenceError) as h:
                res = "halt:%s" % str(h).replace("\t", " ")
            rows.append("%s\t%s\t%s" % (a, b, res))
    return "\n".join(rows) + "\n", m


CONTROLS = (
    # name, va, original byte, patched byte
    ("variant_limit_0x18", 0x452B0C5, 0x19, 0x18),
    ("q_user_19_bytes", 0x452B1C5, 0x14, 0x13),
    ("pg_flag_offset_0x21", 0x452B142, 0x20, 0x21),
    ("e_token_signed", 0x452B292, 0x97, 0x9F),
    ("o_dataful_kind_7", 0x452B201, 0x08, 0x07),
    ("o4_number_offset_0x28", 0x452B235, 0x20, 0x28),
    ("o12_stride_0x15", 0x452B3F8, 0x16, 0x15),
    ("length_compare_setb", 0x452B972, 0x97, 0x92),
    ("args_quote_offset_0x68", 0x458B188, 0x60, 0x68),
    ("o1_pair_stride_0x28", 0x452B800, 0x30, 0x28),
)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = load_image()
    blob = image.blob
    print("target", SHA256)
    for va, size in sorted(REAL.items()):
        s, e = image.exact_fde(va)
        if (s, e - s) != (va, size):
            raise SystemExit("FDE %#x" % va)
    print("interpreted (exact FDEs):", " ".join("%#x:%d" % kv for kv in sorted(REAL.items())))
    for va in sorted(GUARDS):
        s, _ = image.exact_fde(va)
        if s != va:
            raise SystemExit("guard %#x is not an FDE start" % va)
    print("not interpreted (exact FDE starts):", " ".join("%#x" % va for va in sorted(GUARDS)))

    def i32(va):
        return struct.unpack("<i", blob[image.offset(va):image.offset(va) + 4])[0]
    outer = [OUTER_TABLE + i32(OUTER_TABLE + 4 * i) for i in range(7)]
    kinds = [KIND_TABLE + i32(KIND_TABLE + 4 * i) for i in range(13)]
    if outer != OUTER_TARGETS or kinds != KIND_TARGETS:
        raise SystemExit("jump tables")
    print("outer table 0x7d3764:", " ".join("%s:%#x" % (OUTER[i], v) for i, v in enumerate(outer)))
    print("kind table 0x7d3780:", " ".join("%d:%#x" % (i, v) for i, v in enumerate(kinds)))
    for va, hexes in WITNESS.items():
        want = bytes.fromhex(hexes)
        off = image.offset(va)
        if blob[off:off + len(want)] != want:
            raise SystemExit("witness bytes differ at %#x" % va)
    print("witness instructions:", len(WITNESS))
    votes = "name\tspec\n" + "".join("%s\t%s\n" % v for v in VOTE_LIST)
    text_, m = table(image)
    body = [r.split("\t") for r in text_.splitlines()[1:]]
    specs = dict(VOTE_LIST)
    counts, bad = {}, []
    for a, b, res in body:
        kind = res.split(":")[0] if res.startswith(("unmodelled", "halt", "byte")) else res
        counts[kind] = counts.get(kind, 0) + 1
        want = model(specs[a], specs[b])
        got = "unmodelled" if res.startswith("unmodelled") else (int(res) if res in ("-1", "0", "1") else res)
        if want != got:
            bad.append((a, b, res, want))
    if bad:
        raise SystemExit("model differs on %d pairs, first %r" % (len(bad), bad[:5]))
    # A total order on the interpreted pairs: antisymmetric, equal only to itself, transitive by sorting.
    res = {(a, b): r for a, b, r in body}
    for a, b, r in body:
        if r in ("-1", "0", "1"):
            if res[(b, a)] != str(-int(r)):
                raise SystemExit("not antisymmetric: %s %s" % (a, b))
            if (r == "0") != (a == b):
                raise SystemExit("equal votes %s %s" % (a, b))
    guards = sorted({r for _, _, r in body if r.startswith("unmodelled")})
    print("pairs: %d;" % len(body), ", ".join("%s %d" % kv for kv in sorted(counts.items())),
          "; guards reached:", " ".join(g.split(":")[1] for g in guards))
    print("model agrees on all %d pairs" % len(body))
    entered = sorted({image.fde(pc)[0] for pc in m.seen} - set(GUARDS))
    print("functions interpreted:", " ".join("%#x" % v for v in entered))
    if entered != sorted(REAL):
        raise SystemExit("entered an unexpected function")
    for name, va, old, new in CONTROLS:
        off = image.offset(va)
        if blob[off] != old:
            raise SystemExit("control %s: byte at %#x is %#x" % (name, va, blob[off]))
        mutated, _ = table(image, {va: new})
        changed = sum(1 for x, y in zip(text_.splitlines(), mutated.splitlines()) if x != y)
        if not changed:
            raise SystemExit("control %s undetected" % name)
        print("control %-24s %#x: %#04x -> %#04x changes %d pairs" % (name, va, old, new, changed))
    if args.write:
        VOTES.write_text(votes)
        PAIRS.write_text(text_)
        print("wrote", VOTES.relative_to(ROOT), PAIRS.relative_to(ROOT))
    elif VOTES.read_text() != votes or PAIRS.read_text() != text_:
        raise SystemExit("votes.tsv / pairs.tsv differ from the derived tables")
    else:
        print("votes.tsv and pairs.tsv match")


if __name__ == "__main__":
    main()
