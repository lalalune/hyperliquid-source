#!/usr/bin/env python3
"""RE-010 #3924: node #115 validator_l1_vote handler 0x2bef7b0 (arm 21), three copies, interpreted on vectors.

Static only. The pinned ELF is read and its instructions are interpreted by tools/x86_115.py; it is never executed.
This re-derives every claim of README.md:

* the exact FDE extents of the central handler 0x2bef7b0 and the timed/recording copies 0x54cbc70 and 0x54cc2e0
  (1,643 bytes each), their direct calls, the two jump tables of each copy and the R_X86_64_RELATIVE slots;
* the three bodies are the same instruction sequence once call targets and rip displacements are masked;
* cases.tsv: each scenario runs through all three copies. Stubbed by contract and checked for their arguments:
  the signer lookup behind slot 0x64e4f18 (0x3c3d240), the vote tracker behind slot 0x64e79a0 (0x3691520), the
  O clone (0x2ce2ce0 central, 0x566e8e0 in the copies), the apply call (0x2913750 central, 0x50d3f40 timed,
  0x50d3530 recording), the vote drop (0x2ca1930 central, 0x563cb50 in the copies), the allocator, memcpy and the
  allocation-error slot. Every copy must give the same row;
* corruption controls: each patched byte of the central copy must change its table.

Without --write the derived table must equal cases.tsv byte for byte; --write regenerates it.
Standard library only.

    python3 research/work-items/RE-010-node115-validator-l1-vote-handler/verify.py [--write]
"""

import argparse
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (  # noqa: E402
    HEAP_BASE, R8, R9, RAX, RCX, RDI, RDX, RSI, RSP, SHA256, Halt, Machine, decode_range, load_image,
)

TABLE = HERE / "cases.tsv"
SIZE = 1643
# label, start, O clone, apply, drop, first jump table, second jump table, state shift
# The recording copy reads the staking (+0xd88), tracker (+0x4058) and mode (+0xb9a) fields 0xb70 bytes later; the
# time at +0x60/+0x68 is at the same offset in all three.
COPIES = (("central", 0x2BEF7B0, 0x2CE2CE0, 0x2913750, 0x2CA1930, 0x60A520, 0x60A53C, 0),
          ("timed", 0x54CBC70, 0x566E8E0, 0x50D3F40, 0x563CB50, 0x926A9C, 0x926AB8, 0),
          ("recording", 0x54CC2E0, 0x566E8E0, 0x50D3530, 0x563CB50, 0x926AD4, 0x926AF0, 0xB70))
SHIFTED = (0xD88, 0x4058, 0xB9A)
LOOKUP_SLOT, TRACKER_SLOT = 0x64E4F18, 0x64E79A0
ALLOC_SLOT, ALLOC_ERROR_SLOT, MEMCPY_SLOT, PANIC_SLOT = 0x64DF480, 0x64DF498, 0x64DF508, 0x64DF4C0
RELATIVE = {LOOKUP_SLOT: 0x3C3D240, TRACKER_SLOT: 0x3691520, ALLOC_SLOT: 0x6355830, ALLOC_ERROR_SLOT: 0x141E264,
            PANIC_SLOT: 0x1680CAB}
MEMCPY_STUB = 0x7700000100   # synthetic import address: slot 0x64df508 is an import, not a RELATIVE slot
NICHE = 0x800000000000000D   # tag of variant 0; the dataful variant 5 (O) keeps any word <= 0x800000000000000c
# Raw bytes of the central copy that carry the claims (address: hex).
WITNESS = {
    0x2BEF7CD: "49bd0d00000000000080",     # movabs $0x800000000000000d,%r13  tag of variant 0
    0x2BEF7DD: "0f8384000000",             # jae: a niche word skips the signer lookup
    0x2BEF7E3: "498db7880d0000",           # lea 0xd88(%r15),%rsi             lookup argument
    0x2BEF7F2: "ff1520578f03",             # call *0x64e4f18                  0x3c3d240
    0x2BEF802: "4c0f45e0",                 # cmovne %rax,%r12                 Some(validator) replaces the user
    0x2BEF822: "4d8da758400000",           # lea 0x4058(%r15),%r12            tracker
    0x2BEF829: "410fb6af9a0b0000",         # movzbl 0xb9a(%r15),%ebp          mode byte
    0x2BEF831: "418b4f68",                 # mov 0x68(%r15),%ecx              time, low word
    0x2BEF839: "498b4f60",                 # mov 0x60(%r15),%rcx              time, high word
    0x2BEFADA: "ff15c07e8f03",             # call *0x64e79a0                  0x3691520
    0x2BEFAF0: "81f9a2010000",             # cmp $0x1a2,%ecx
    0x2BEFAF8: "3c01",                     # cmp $0x1,%al                     only byte 1 applies the vote
    0x2BEFD5C: "e8ef39d2ff",               # call 0x2913750                   apply
    0x2BEFD61: "6681bc2400010000a201",     # cmpw $0x1a2,0x100(%rsp)
    0x2BEFD6D: "b001",                     # mov $0x1,%al                     applied byte
    0x2BEFDD8: "e8531b0b00",               # call 0x2ca1930                   drop the input vote
}
CONTROLS = (
    ("lookup_for_niche_words", 0x2BEF7DE, 0x83, 0x82),   # jae -> jb: the lookup runs for D..E, not O
    ("lookup_result_ignored", 0x2BEF804, 0x45, 0x44),    # cmovne -> cmove
    ("tracker_ok_word", 0x2BEFAF2, 0xA2, 0xA3),          # cmp $0x1a2 -> $0x1a3 after the tracker
    ("apply_byte_2", 0x2BEFAF9, 0x01, 0x02),             # cmp $0x1,%al -> $0x2
    ("apply_ok_word", 0x2BEFD69, 0xA2, 0xA3),            # cmpw $0x1a2 -> $0x1a3 after apply
    ("applied_byte_0", 0x2BEFD6E, 0x01, 0x00),           # mov $0x1,%al -> $0x0
    ("apply_clone_c_as_q", 0x2BEFD24, 0x02, 0x01),       # add $0x2,%r13 -> $0x1 (C passed to apply as Q)
    ("tracker_c_as_q", 0x2BEFA9E, 0x02, 0x01),           # lea 0x2(%r13) -> 0x1 (C passed to the tracker as Q)
)

OUT, VOTE, USER_AT, STATE = HEAP_BASE + 0x100, HEAP_BASE + 0x200, HEAP_BASE + 0x300, HEAP_BASE + 0x10000
TEXT_SRC, ALLOC_AREA = HEAP_BASE + 0x3000, HEAP_BASE + 0x20000
USER = bytes(range(0x31, 0x45))
VALIDATOR = bytes(range(0x81, 0x95))
ADDRESS = bytes(range(0x61, 0x75))
FILL = bytes((0x40 + i) & 0xFF for i in range(0xB0))
STATE_TIME = bytes(range(0xD0, 0xDC))   # +0x60: u64 then u32
MODE = 0x03
TRACKER_ERROR, APPLY_ERROR = 0x2C, 0x37
NAMES = "DQCPGOE"

# name, word, text, flag byte, lookup result (None or validator), tracker result, apply result
# tracker result: "err" or the byte returned with word 0x1a2; apply result: "ok" or "err".
KINDS = (("D_len0", NICHE + 0, "", 1), ("D_len5", NICHE + 0, "x" * 5, 1), ("D_len20", NICHE + 0, "x" * 20, 1),
         ("Q", NICHE + 1, "", 1), ("C_HYPE", NICHE + 2, "HYPE", 1), ("C_A", NICHE + 2, "A", 1),
         ("P_len20", NICHE + 3, "x" * 20, 1), ("P_len3_flag0", NICHE + 3, "x" * 3, 0),
         ("G_len3_flag0", NICHE + 4, "x" * 3, 0), ("G_len0", NICHE + 4, "", 1), ("E", NICHE + 6, "", 1),
         ("O_word_0", 0, "", 1), ("O_word_3", 3, "", 1), ("O_word_8000000000000000", 0x8000000000000000, "", 1),
         ("O_word_800000000000000c", 0x800000000000000C, "", 1), ("O_niche_word", NICHE + 5, "", 1))
SCENARIOS = []
for name, word, text, flag in KINDS:
    for lookup in (None, VALIDATOR):
        SCENARIOS.append(("%s_%s" % (name, "signer" if lookup else "user"), word, text, flag, lookup, 1, "ok"))
for name, word, text, flag in (KINDS[1], KINDS[3], KINDS[4], KINDS[6], KINDS[12]):
    for tracker, apply in (("err", "ok"), (0, "ok"), (2, "ok"), (0xFF, "ok"), (1, "err")):
        label = "tracker_err" if tracker == "err" else "tracker_%d%s" % (tracker, "_apply_err" if apply == "err"
                                                                         else "")
        SCENARIOS.append(("%s_%s" % (name, label), word, text, flag, VALIDATOR, tracker, apply))
HEADER = "scenario\tvariant\tlength\tflag\tlookup\tvoter\ttracker\ttracker_vote\tapply\tapply_vote\treply\tdrops\tallocs"


def variant_of(word):
    return word - NICHE if NICHE <= word <= NICHE + 6 and word != NICHE + 5 else 5


def run(image, copy, scenario, patches=None):
    _, start, oclone, apply_fn, drop_fn, _, _, shift = copy
    name, word, text, flag, lookup_result, tracker_result, apply_result = scenario
    raw = text.encode("latin-1")
    var = variant_of(word)
    m = Machine(image, patches)
    m.memory.reset()
    put = m.memory.put_bytes
    w = m.memory.write
    rd = m.memory.read
    for slot, target in RELATIVE.items():
        m.memory.statics[slot] = target
    m.memory.statics[MEMCPY_SLOT] = MEMCPY_STUB
    log = {"lookup": "-", "voter": "-", "tracker": "-", "tracker_vote": "-", "apply": "-", "apply_vote": "-",
           "drops": [], "allocs": [], "clones": []}
    heap = [ALLOC_AREA]

    def alloc(mm):
        size = mm.regs[RDI]
        log["allocs"].append(size)
        mm.regs[RAX] = heap[0]
        heap[0] += (size + 15) & ~15

    def memcpy(mm):
        m.memory.copy(mm.regs[RDI], mm.regs[RSI], mm.regs[RDX])
        mm.regs[RAX] = mm.regs[RDI]

    def alloc_error(mm):
        raise Halt("allocation error")

    def panic(mm):
        raise Halt("panic slot")

    def lookup(mm):
        if mm.regs[RSI] != STATE + shift + 0xD88 or mm.regs[RDX] != USER_AT:
            raise Halt("lookup arguments")
        out = mm.regs[RDI]
        if lookup_result is None:
            w(out, 1, 0)
            put(out + 1, bytes([0x99]) * 20)    # garbage must be ignored when the flag is 0
        else:
            w(out, 1, 1)
            put(out + 1, lookup_result)
        log["lookup"] = "some" if lookup_result else "none"

    def describe(v):
        """The vote a callee received at v, relative to the input vote."""
        body = m.memory.bytes_at(v, 0xB0)
        tag = rd(v, 8)
        if v == VOTE:
            return "input"
        if body == bytes([0xC1]) * 0xB0:
            return "O:clone"
        if body == m.memory.bytes_at(VOTE, 0xB0) and var in (1, 6):
            return "%s:copy" % NAMES[var]
        index = tag - NICHE
        if not 0 <= index <= 6 or index in (1, 5, 6):
            return "tag%#x" % tag
        cap, ptr, length = rd(v + 8, 8), rd(v + 0x10, 8), rd(v + 0x18, 8)
        got = m.memory.bytes_at(ptr, length) if length else b""
        if got != raw or cap != length or (length and ptr == TEXT_SRC) or (not length and ptr != 1):
            return "%s:bad-string" % NAMES[index]
        if length:
            if ptr in log["clones"]:
                return "%s:reused-buffer" % NAMES[index]
            log["clones"].append(ptr)
        out = "%s:clone" % NAMES[index]
        if index == 2:
            out += ",address" if m.memory.bytes_at(v + 0x20, 20) == ADDRESS else ",other"
        elif index in (3, 4):
            out += ",flag=%d" % rd(v + 0x20, 1)
        return out

    def tracker(mm):
        if mm.regs[RSI] != STATE + shift + 0x4058 or mm.regs[RDX] & 0xFF != MODE:
            raise Halt("tracker state or mode")
        if m.memory.bytes_at(mm.regs[RCX], 12) != STATE_TIME:
            raise Halt("tracker time")
        if rd(mm.regs[RSP], 8) != STATE + shift + 0xD88:
            raise Halt("tracker stack argument")
        voter = m.memory.bytes_at(mm.regs[R8], 20)
        log["voter"] = {USER: "user", VALIDATOR: "validator"}.get(voter, "other")
        log["tracker_vote"] = describe(mm.regs[R9])
        out = mm.regs[RDI]
        if tracker_result == "err":
            put(out, FILL[:0x70])
            w(out, 2, TRACKER_ERROR)
            log["tracker"] = "err"
        else:
            w(out, 2, 0x1A2)
            w(out + 2, 1, tracker_result)
            log["tracker"] = "ok:%d" % tracker_result

    def oclone_hook(mm):
        if mm.regs[RSI] != VOTE:
            raise Halt("O clone input is not the vote")
        put(mm.regs[RDI], bytes([0xC1]) * 0xB0)

    def apply_hook(mm):
        if mm.regs[RDX] != STATE:
            raise Halt("apply state")
        log["apply_vote"] = describe(mm.regs[RSI])
        out = mm.regs[RDI]
        if apply_result == "ok":
            w(out, 2, 0x1A2)
            log["apply"] = "ok"
        else:
            put(out, FILL[0x10:0x80])
            w(out, 2, APPLY_ERROR)
            log["apply"] = "err"

    def drop_hook(mm):
        log["drops"].append("input" if mm.regs[RDI] == VOTE else "%#x" % mm.regs[RDI])

    m.calls = {oclone: oclone_hook, apply_fn: apply_hook, drop_fn: drop_hook}
    m.slots = {RELATIVE[LOOKUP_SLOT]: lookup, RELATIVE[TRACKER_SLOT]: tracker, RELATIVE[ALLOC_SLOT]: alloc,
               RELATIVE[ALLOC_ERROR_SLOT]: alloc_error, MEMCPY_STUB: memcpy, RELATIVE[PANIC_SLOT]: panic}
    put(TEXT_SRC, raw)
    put(VOTE, FILL)
    w(VOTE, 8, word)
    if var in (0, 2, 3, 4):
        w(VOTE + 8, 8, len(raw))
        w(VOTE + 0x10, 8, TEXT_SRC)
        w(VOTE + 0x18, 8, len(raw))
        if var == 2:
            put(VOTE + 0x20, ADDRESS)
        else:
            w(VOTE + 0x20, 1, flag)
    put(USER_AT, USER)
    put(STATE, bytes(0x4D00))
    put(STATE + 0x60, STATE_TIME)
    w(STATE + shift + 0xB9A, 1, MODE)
    w(STATE + (0xB70 - shift) + 0xB9A, 1, MODE ^ 0x5A)   # the other copy's mode byte must not be read
    put(OUT, bytes([0xEE]) * 0x80)
    ret = m.run(start, {RDI: OUT, RSI: STATE, RDX: USER_AT, RCX: VOTE})
    if ret != OUT:
        raise Halt("return value is not the reply pointer")
    code = rd(OUT, 2)
    if code == 0x1A2:
        reply = "ok:%d" % rd(OUT + 2, 1)
        if m.memory.bytes_at(OUT + 3, 0x6D) != bytes([0xEE]) * 0x6D:
            reply += ",written"
    else:
        body = m.memory.bytes_at(OUT, 0x70)
        if code == TRACKER_ERROR and body == TRACKER_ERROR.to_bytes(2, "little") + FILL[2:0x70]:
            reply = "err:%#x,copied" % code
        elif code == APPLY_ERROR and body == APPLY_ERROR.to_bytes(2, "little") + FILL[0x12:0x80]:
            reply = "err:%#x,copied" % code
        else:
            reply = "err:%#x,partial" % code
    return [name, NAMES[var], str(len(raw)) if var in (0, 2, 3, 4) else "-",
            str(flag) if var in (3, 4) else "-", log["lookup"], log["voter"], log["tracker"], log["tracker_vote"],
            log["apply"], log["apply_vote"], reply, ",".join(log["drops"]) or "-",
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
    """The `lea table(%rip)` operands in instruction order (one per distinct table) and their seven targets."""
    start = rows[0].va
    bases = []
    for r in rows:
        if r.op == "lea" and r.rip_at is not None and r.b[4] not in bases:
            bases.append(r.b[4])
    if len(bases) != 2:
        raise SystemExit("expected two jump tables at %#x" % start)
    out = []
    for base in bases:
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
    print("FDE extents: 0x2bef7b0, 0x54cbc70, 0x54cc2e0 each %d bytes" % SIZE)
    rel = image.relative()
    for slot, target in RELATIVE.items():
        if rel.get(slot) != target:
            raise SystemExit("slot %#x -> %#x, expected %#x" % (slot, rel.get(slot, 0), target))
    if MEMCPY_SLOT in rel:
        raise SystemExit("memcpy slot unexpectedly RELATIVE")
    print("RELATIVE slots:", ", ".join("%#x->%#x" % kv for kv in RELATIVE.items()))
    blob = image.blob
    for va, hexes in WITNESS.items():
        want = bytes.fromhex(hexes)
        off = image.offset(va)
        if blob[off:off + len(want)] != want:
            raise SystemExit("witness bytes differ at %#x" % va)
    print("witness instructions:", len(WITNESS))
    seqs, tables = [], []
    for label, start, oclone, apply_fn, drop_fn, t1, t2, _ in COPIES:
        rows = decode_range(image, start, start + SIZE)
        direct = sorted({r.target for r in rows if r.op == "call"} - {0x63F0A50})   # _Unwind_Resume@plt
        if direct != sorted({oclone, apply_fn, drop_fn}):
            raise SystemExit("%s direct calls %s" % (label, [hex(c) for c in direct]))
        slots = sorted({r.a[4] for r in rows if r.op == "calli"})
        if slots != sorted({LOOKUP_SLOT, TRACKER_SLOT, ALLOC_SLOT, ALLOC_ERROR_SLOT, MEMCPY_SLOT, PANIC_SLOT}):
            raise SystemExit("%s slots %s" % (label, [hex(x) for x in slots]))
        tab = jump_tables(image, rows)
        if (tab[0][0], tab[1][0]) != (t1, t2):
            raise SystemExit("%s jump tables %#x %#x" % (label, tab[0][0], tab[1][0]))
        seqs.append(rows)
        tables.append(tab)
    if not all([t[1] for t in tab] == [t[1] for t in tables[0]] for tab in tables):
        raise SystemExit("jump table targets differ between copies")
    print("jump tables:", "; ".join("%s %s" % (c[0], ", ".join("%#x" % t[0] for t in tab))
                                    for c, tab in zip(COPIES, tables)),
          "(targets equal relative to each start)")
    for which, (_, targets) in zip(("first", "second"), tables[0]):
        print("%s table (variant -> +offset):" % which, ", ".join("%s:+%#x" % (NAMES[i], o)
                                                                 for i, o in enumerate(targets)))
    index = [{r.va: i for i, r in enumerate(rows)} for rows in seqs]
    for other in (1, 2):
        shift = COPIES[other][7]
        if len(seqs[0]) != len(seqs[other]):
            raise SystemExit("instruction counts differ")
        moved = 0
        for a, b in zip(seqs[0], seqs[other]):
            x, y = shape(a, index[0]), shape(b, index[other])
            if x == y:
                continue
            # Only a [r15 + disp] state operand may differ, and only by the copy's shift.
            src = (a.b, b.b) if a.b != b.b else (a.a, b.a)
            ok = (shift and src[0] and src[0][0] == "m" and src[0][4] in SHIFTED
                  and src[1][:4] == src[0][:4] and src[1][4] == src[0][4] + shift
                  and x[:1] == y[:1])
            if not ok:
                raise SystemExit("copy %s differs at %#x / %#x" % (COPIES[other][0], a.va, b.va))
            moved += 1
        print("%s copy: equal outside call targets and rip displacements; %d state operands moved by %#x"
              % (COPIES[other][0], moved, shift))
    print("instructions per copy: %d" % len(seqs[0]))
    derived = {copy[0]: table(image, copy) for copy in COPIES}
    if not (derived["central"] == derived["timed"] == derived["recording"]):
        for a, b, c in zip(*(derived[k].splitlines() for k in ("central", "timed", "recording"))):
            if not a == b == c:
                print(a, b, c, sep="\n")
                break
        raise SystemExit("copies disagree on the vectors")
    text = derived["central"]
    if "halt:" in text:
        raise SystemExit("a scenario halted:\n" + text)
    for name, va, old, new in CONTROLS:
        off = image.offset(va)
        if blob[off] != old:
            raise SystemExit("control %s: byte at %#x is %#x" % (name, va, blob[off]))
        mutated = table(image, COPIES[0], {va: new})
        changed = sum(1 for x, y in zip(text.splitlines(), mutated.splitlines()) if x != y)
        if not changed:
            raise SystemExit("control %s undetected" % name)
        print("control %-24s %#x: %#04x -> %#04x changes %d rows" % (name, va, old, new, changed))
    print("scenarios:", len(SCENARIOS), "on each of", len(COPIES), "copies; copies agree")
    if args.write:
        TABLE.write_text(text)
        print("wrote", TABLE.relative_to(ROOT))
    elif TABLE.read_text() != text:
        raise SystemExit("cases.tsv differs from the derived table")
    else:
        print("cases.tsv matches")


if __name__ == "__main__":
    main()
