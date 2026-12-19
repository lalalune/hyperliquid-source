#!/usr/bin/env python3
"""RE-010 #3924: node #115 validator_l1_vote entry handler (arm 21), three router copies, interpreted on vectors.

Static only. The pinned ELF is read and its instructions are interpreted by tools/x86_115.py; it is never executed.
This re-derives every claim of README.md:

* the exact FDE extents of the central copy 0x285c300 and the timed/recording copies 0x50a4f80 and 0x50a53b0
  (1,071 bytes each), their direct calls, the two jump tables of each copy and the R_X86_64_RELATIVE slots;
* the three bodies are the same instruction sequence once call targets and rip displacements are masked;
* cases.tsv: each scenario runs through all three copies. The token-name validator behind slot 0x64e4e58
  (0x4308890) runs as #115 code. Stubbed by contract: the OutcomeDeployOperation conversion (direct call
  0x2938c20 central, 0x510e650 in the copies), the vote handler (direct call 0x2bef7b0 central, 0x54cbc70 timed,
  0x54cc2e0 recording), the allocator, memcpy, the allocation-error slot and the token check's panic slot 0x64df520 (0x1681da0). Every copy must give the
  same row;
* corruption controls: each patched byte of the central copy must change its table.

Without --write the derived table must equal cases.tsv byte for byte; --write regenerates it.
Standard library only.

    python3 research/work-items/RE-010-node115-validator-l1-vote-behaviour/verify.py [--write]
"""

import argparse
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (  # noqa: E402
    HEAP_BASE, RAX, RCX, RDI, RDX, RSI, SHA256, STACK_MARK, Halt, Machine, decode_range, load_image,
)

TABLE = HERE / "cases.tsv"
SIZE = 1071
# label, start, conversion (O arm), vote handler, first jump table, second jump table
COPIES = (("central", 0x285C300, 0x2938C20, 0x2BEF7B0, 0x5F7A1C, 0x5F7A38),
          ("timed", 0x50A4F80, 0x510E650, 0x54CBC70, None, None),
          ("recording", 0x50A53B0, 0x510E650, 0x54CC2E0, None, None))
TOKEN_SLOT, TOKEN_CHECK = 0x64E4E58, 0x4308890
ALLOC_SLOT, ALLOC_ERROR_SLOT, MEMCPY_SLOT, PANIC_SLOT = 0x64DF480, 0x64DF498, 0x64DF508, 0x64DF520
RELATIVE = {TOKEN_SLOT: TOKEN_CHECK, ALLOC_SLOT: 0x6355830, ALLOC_ERROR_SLOT: 0x141E264, PANIC_SLOT: 0x1681DA0}
MEMCPY_STUB = 0x7700000100   # synthetic import address: slot 0x64df508 is an import, not a RELATIVE slot
NICHE = 0x800000000000000D   # tag of variant 0; the dataful variant 5 (O) keeps any word <= 0x800000000000000c
# Raw bytes of the central copy that carry the claims (address: hex).
WITNESS = {
    0x285C314: "48bdf3ffffffffffff7f",     # movabs $0x7ffffffffffffff3,%rbp   tag base (+0x1a = variant 0)
    0x285C325: "4c8d4519",                 # lea 0x19(%rbp),%r8               0x800000000000000c: dataful bound
    0x285C32C: "b805000000",               # mov $0x5,%eax                    dataful -> index 5
    0x285C365: "ff159d31c803",             # call *0x64df508                  O/Q/E: memcpy 0xb0 bytes
    0x285C374: "4883f965",                 # cmp $0x65,%rcx                   D/G: length >= 101 ...
    0x285C37E: "4883f915",                 # cmp $0x15,%rcx                   ... >= 21
    0x285C399: "ff15b98ac803",             # call *0x64e4e58                  C: token name check
    0x285C407: "4983ff64",                 # cmp $0x64,%r15                   P: length > 100 ...
    0x285C415: "66b85801",                 # mov $0x158,%ax
    0x285C538: "4983ff14",                 # cmp $0x14,%r15                   ... > 20
    0x285C53E: "66b85501",                 # mov $0x155,%ax
    0x285C689: "e822313900",               # call 0x2bef7b0                   vote handler
    0x285C69E: "81f9a2010000",             # cmp $0x1a2,%ecx
    0x285C6A6: "c6030a",                   # movb $0xa,(%rbx)                 accepted reply tag
    0x285C709: "c6030f",                   # movb $0xf,(%rbx)                 error reply tag
}
CONTROLS = (
    ("dataful_bound_0x1a", 0x285C328, 0x19, 0x1A),        # lea 0x19(%rbp) -> 0x1a: D's tag word is read as dataful O
    ("dg_limit_101", 0x285C377, 0x65, 0x66),              # cmp $0x65 -> $0x66 (D and G)
    ("dg_limit_21", 0x285C381, 0x15, 0x16),               # cmp $0x15 -> $0x16 (D and G)
    ("p_limit_101", 0x285C40A, 0x64, 0x65),               # cmp $0x64 -> $0x65 (P)
    ("p_limit_21", 0x285C53B, 0x14, 0x15),                # cmp $0x14 -> $0x15 (P)
    ("token_ok_word", 0x285C3A5, 0xA2, 0xA3),             # cmp $0x1a2 after the token check -> 0x1a3
    ("c_tag_0x1b", 0x285C60F + 3, 0x1C, 0x1B),            # add $0x1c,%rbp -> 0x1b (C is passed on as Q)
    ("error_tag_0xe", 0x285C70B, 0x0F, 0x0E),             # movb $0xf -> $0xe
)

OUT, VOTE, USER_AT, STATE = HEAP_BASE + 0x100, HEAP_BASE + 0x200, HEAP_BASE + 0x300, HEAP_BASE + 0x1000
TEXT_SRC, ALLOC_AREA = HEAP_BASE + 0x3000, HEAP_BASE + 0x10000
USER = bytes(range(0x31, 0x45))
ADDRESS = bytes(range(0x61, 0x75))
FILL = bytes((0x40 + i) & 0xFF for i in range(0xB0))
HANDLER_ERROR, HANDLER_BYTE = 0x2C, 0x5A
NAMES = "DQCPGOE"

# name, word (variant tag or a dataful word), text, flag byte, handler ok
SCENARIOS = []
for v, label in ((0, "D"), (3, "P"), (4, "G")):
    for n in (0, 1, 20, 21, 99, 100, 101, 1000):
        SCENARIOS.append(("%s_len%d" % (label, n), NICHE + v, "x" * n, 1, 1))
SCENARIOS += [("P_len20_flag0", NICHE + 3, "x" * 20, 0, 1), ("G_len5_flag0", NICHE + 4, "x" * 5, 0, 1)]
for text in ("", "A", "Z", "@", "[", "a", "1", "AB", "A1", "A9", "A:", "A/", "1A", "a1", "AB1", "A1B", "AB12",
             "ABCDE9", "ABCDEF", "ABCDEFG", "ABCDEF1", "HYPE", "PURR", "UBTC", "K\xc3\x89", "\xc3\x89"):
    SCENARIOS.append(("C_%s" % (text.encode("latin-1").hex() or "empty"), NICHE + 2, text, 1, 1))
SCENARIOS += [
    ("Q", NICHE + 1, "", 1, 1),
    ("E", NICHE + 6, "", 1, 1),
    ("O_niche_word", NICHE + 5, "", 1, 1),
    ("O_word_0", 0, "", 1, 1),
    ("O_word_8000000000000000", 0x8000000000000000, "", 1, 1),
    ("O_word_800000000000000c", 0x800000000000000C, "", 1, 1),
    ("D_len5_handler_error", NICHE + 0, "x" * 5, 1, 0),
    ("C_HYPE_handler_error", NICHE + 2, "HYPE", 1, 0),
    ("Q_handler_error", NICHE + 1, "", 1, 0),
    ("O_handler_error", 3, "", 1, 0),
]
HEADER = "scenario\tvariant\tlength\ttext\tflag\thandler_ok\treply\terror\terror_word\tpassed\tallocs"


def variant_of(word):
    return word - NICHE if NICHE <= word <= NICHE + 6 and word != NICHE + 5 else 5


def run(image, copy, scenario, patches=None):
    _, start, convert, handler, *_ = copy
    name, word, text, flag, handler_ok = scenario
    raw = text.encode("latin-1")
    m = Machine(image, patches)
    m.memory.reset()
    put = m.memory.put_bytes
    w = m.memory.write
    rd = m.memory.read
    for slot, target in RELATIVE.items():
        m.memory.statics[slot] = target
    m.memory.statics[MEMCPY_SLOT] = MEMCPY_STUB
    m.real = frozenset({TOKEN_CHECK})
    log = {"passed": "-", "allocs": []}
    heap = [ALLOC_AREA]

    def alloc(mm):
        size = mm.regs[RDI]
        log["allocs"].append(size)
        mm.regs[RAX] = heap[0]
        heap[0] += (size + 15) & ~15

    def memcpy(mm):
        m.memory.copy(mm.regs[RDI], mm.regs[RSI], mm.regs[RDX])
        mm.regs[RAX] = mm.regs[RDI]

    def panic(mm):
        raise Halt("token check panicked")

    def alloc_error(mm):
        raise Halt("allocation error")

    def converted(mm):
        if mm.regs[RSI] != VOTE:
            raise Halt("conversion input is not the vote")
        put(mm.regs[RDI], bytes([0xC0]) * 0xB0)

    def handled(mm):
        if mm.regs[RSI] != STATE or mm.regs[RDX] != USER_AT:
            raise Halt("handler arguments")
        v = mm.regs[RCX]
        body = m.memory.bytes_at(v, 0xB0)
        tag = rd(v, 8)
        if body == bytes([0xC0]) * 0xB0:
            passed = "converted"
        elif body == m.memory.bytes_at(VOTE, 0xB0):
            passed = "verbatim"
        else:
            index = tag - NICHE
            cap, ptr, length = rd(v + 8, 8), rd(v + 0x10, 8), rd(v + 0x18, 8)
            got = m.memory.bytes_at(ptr, length) if length else b""
            if got != raw or cap != length or (length and ptr == TEXT_SRC) or (not length and ptr != 1):
                raise Halt("string not cloned exactly")
            passed = "%s:clone" % NAMES[index] if 0 <= index <= 6 else "tag%#x" % tag
            if index == 2:
                passed += ",address" if m.memory.bytes_at(v + 0x20, 20) == ADDRESS else ",other"
            elif index in (3, 4):
                passed += ",flag=%d" % rd(v + 0x20, 1)
        log["passed"] = passed
        out = mm.regs[RDI]
        if handler_ok:
            w(out, 2, 0x1A2)
            w(out + 2, 1, HANDLER_BYTE)
        else:
            put(out, FILL[:0x70])
            w(out, 2, HANDLER_ERROR)

    m.calls = {convert: converted, handler: handled}
    m.slots = {RELATIVE[ALLOC_SLOT]: alloc, RELATIVE[ALLOC_ERROR_SLOT]: alloc_error, MEMCPY_STUB: memcpy,
               RELATIVE[PANIC_SLOT]: panic}
    put(TEXT_SRC, raw)
    put(VOTE, FILL)
    w(VOTE, 8, word)
    if variant_of(word) in (0, 2, 3, 4):
        w(VOTE + 8, 8, len(raw) + 3)             # capacity differs from the length on purpose
        w(VOTE + 0x10, 8, TEXT_SRC)
        w(VOTE + 0x18, 8, len(raw))
        if variant_of(word) == 2:
            put(VOTE + 0x20, ADDRESS)
        else:
            w(VOTE + 0x20, 1, flag)
    put(USER_AT, USER)
    put(STATE, bytes(0x100))
    put(OUT, bytes([0xEE]) * 0x80)
    ret = m.run(start, {RDI: OUT, RSI: VOTE, RDX: USER_AT, RCX: STATE})
    if ret != OUT:
        raise Halt("return value is not the reply pointer")
    tag = rd(OUT, 1)
    error = error_word = "-"
    if tag == 0x0A:
        reply = "accepted:%#x" % rd(OUT + 1, 1)
    elif tag == 0x0F:
        code = rd(OUT + 0x10, 2)
        error = "%#x" % code
        if code == HANDLER_ERROR:
            error_word = "copied" if m.memory.bytes_at(OUT + 0x12, 0x6E) == FILL[2:0x70] else "partial"
        else:
            p = rd(OUT + 0x18, 8)
            # 0x155/0x158 leave rsi there; the token check writes only its u16, so the rest is unwritten stack.
            error_word = {VOTE: "vote+0", VOTE + 8: "vote+8", int.from_bytes(bytes([STACK_MARK]) * 8, "little"):
                          "unwritten"}.get(p, "%#x" % p)
        reply = "error"
    else:
        reply = "tag%#x" % tag
    shown = raw.decode("latin-1").encode("unicode_escape").decode() if variant_of(word) == 2 else "-"
    return [name, NAMES[variant_of(word)], str(len(raw)) if variant_of(word) in (0, 2, 3, 4) else "-", shown or '""',
            str(flag) if variant_of(word) in (3, 4) else "-", str(handler_ok), reply, error, error_word, log["passed"],
            ",".join(map(str, log["allocs"])) or "-"]


def table(image, copy, patches=None):
    lines = [HEADER]
    for scenario in SCENARIOS:
        try:
            lines.append("\t".join(run(image, copy, scenario, patches)))
        except Halt as e:
            lines.append("%s\thalt:%s" % (scenario[0], e))
    return "\n".join(lines) + "\n"


def shape(row, index):
    """Instruction without call targets and rip displacements, branch targets as instruction indices."""
    if row.op == "call":
        return ("call",)
    if row.op in ("jcc", "jmp"):
        return (row.op, row.cc, index.get(row.target, "outside"))

    def operand(o):
        if o is None or row.rip_at is not None and o[0] == "m":
            return "rip" if o is not None else None
        return o
    return (row.op, operand(row.a), operand(row.b), row.width, row.cc, row.imm_size)


def jump_tables(image, rows):
    """The two `lea table(%rip)` operands in instruction order and their seven targets each (relative to start)."""
    start = rows[0].va
    leas = [r for r in rows if r.op == "lea" and r.rip_at is not None]
    if len(leas) != 2:
        raise SystemExit("expected two rip-relative leas at %#x" % start)
    out = []
    for r in leas:
        base = r.b[4]
        off = image.offset(base)
        out.append((base, tuple(base + struct.unpack("<i", image.blob[off + 4 * i:off + 4 * i + 4])[0] - start
                                for i in range(7))))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = load_image()
    print("target", SHA256)
    for _, start, *_ in COPIES:
        s, e = image.exact_fde(start)
        if s != start or e - s != SIZE:
            raise SystemExit("FDE %#x: %#x..%#x" % (start, s, e))
    print("FDE extents: 0x285c300, 0x50a4f80, 0x50a53b0 each %d bytes" % SIZE)
    rel = image.relative()
    for slot, target in RELATIVE.items():
        if rel.get(slot) != target:
            raise SystemExit("slot %#x -> %#x, expected %#x" % (slot, rel.get(slot, 0), target))
    if MEMCPY_SLOT in rel:
        raise SystemExit("memcpy slot unexpectedly RELATIVE")
    s, e = image.exact_fde(TOKEN_CHECK)
    calls = [r for r in decode_range(image, s, e) if r.op in ("call", "calli")]
    if (s, e) != (0x4308890, 0x4308AAF) or [r.a[4] for r in calls if r.op == "calli"] != [PANIC_SLOT]:
        raise SystemExit("token check extent or calls changed")
    print("RELATIVE slots:", ", ".join("%#x->%#x" % kv for kv in RELATIVE.items()),
          "; token check FDE 0x4308890..0x4308aaf, one indirect call (panic slot 0x64df520)")
    blob = image.blob
    for va, hexes in WITNESS.items():
        want = bytes.fromhex(hexes.replace(" ", ""))
        off = image.offset(va)
        if blob[off:off + len(want)] != want:
            raise SystemExit("witness bytes differ at %#x" % va)
    print("witness instructions:", len(WITNESS))
    seqs, tables = [], []
    for label, start, convert, handler, *_ in COPIES:
        rows = decode_range(image, start, start + SIZE)
        direct = sorted({r.target for r in rows if r.op == "call"})
        if direct != sorted({convert, handler}):
            raise SystemExit("%s direct calls %s" % (label, [hex(c) for c in direct]))
        slots = sorted({r.a[4] for r in rows if r.op == "calli"})
        if slots != sorted({TOKEN_SLOT, ALLOC_SLOT, ALLOC_ERROR_SLOT, MEMCPY_SLOT}):
            raise SystemExit("%s slots %s" % (label, [hex(x) for x in slots]))
        seqs.append(rows)
        tables.append(jump_tables(image, rows))
    if tables[0][0][0] != COPIES[0][4] or tables[0][1][0] != COPIES[0][5]:
        raise SystemExit("central jump tables moved")
    if not all([t[1] for t in tab] == [t[1] for t in tables[0]] for tab in tables):
        raise SystemExit("jump table targets differ between copies")
    print("jump tables:", "; ".join("%s %s" % (c[0], ", ".join("%#x" % t[0] for t in tab))
                                    for c, tab in zip(COPIES, tables)),
          "(targets equal relative to each start)")
    print("first table (variant -> +offset):", ", ".join("%s:+%#x" % (NAMES[i], o)
                                                       for i, o in enumerate(tables[0][0][1])))
    print("second table (variant -> +offset):", ", ".join("%s:+%#x" % (NAMES[i], o)
                                                        for i, o in enumerate(tables[0][1][1])))
    index = [{r.va: i for i, r in enumerate(rows)} for rows in seqs]
    for other in (1, 2):
        if len(seqs[0]) != len(seqs[other]):
            raise SystemExit("instruction counts differ")
        for a, b in zip(seqs[0], seqs[other]):
            if shape(a, index[0]) != shape(b, index[other]):
                raise SystemExit("copy %s differs at %#x / %#x" % (COPIES[other][0], a.va, b.va))
    print("instructions per copy: %d; equal outside call targets and rip displacements" % len(seqs[0]))
    derived = {copy[0]: table(image, copy) for copy in COPIES}
    if not (derived["central"] == derived["timed"] == derived["recording"]):
        raise SystemExit("copies disagree on the vectors")
    text = derived["central"]
    if "halt:" in text:
        raise SystemExit("a scenario halted:\n" + text)
    for name, va, old, new in CONTROLS:
        off = image.offset(va)
        if blob[off] != old:
            raise SystemExit("control %s: byte at %#x is %#x" % (name, va, blob[off]))
        mutated = table(image, COPIES[0], {va: new})
        if mutated == text:
            raise SystemExit("control %s did not change the table" % name)
        changed = sum(1 for x, y in zip(text.splitlines(), mutated.splitlines()) if x != y)
        print("control %s: %d rows change" % (name, changed))
    rows = len(text.splitlines()) - 1
    if args.write:
        TABLE.write_text(text)
        print("wrote", TABLE.relative_to(ROOT), rows, "rows")
    elif TABLE.read_text() != text:
        raise SystemExit("cases.tsv differs from the derived table")
    print("cases.tsv: %d scenarios x 3 copies agree; %d controls change it" % (rows, len(CONTROLS)))
    print("OK")


if __name__ == "__main__":
    main()
