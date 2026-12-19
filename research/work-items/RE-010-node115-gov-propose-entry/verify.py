#!/usr/bin/env python3
"""RE-010 #3924: node #115 gov-propose entry handler, three router copies, interpreted on boundary vectors.

Static only. The pinned ELF is read and its instructions are interpreted by tools/x86_115.py; it is never executed.
This re-derives every claim of README.md:

* the exact FDE extents of the central copy 0x2484830 and the timed/recording copies 0x59daa80 and 0x59daf10
  (1,154 bytes each), their direct calls and their indirect slots with the R_X86_64_RELATIVE targets;
* the three bodies are the same instruction sequence once the direct call displacements, the rip displacements
  and the swapped spill slots [rsp] / [rsp+8] are masked (the census below prints the differing lines);
* cases.tsv: each scenario is run through all three copies. Stubs (with their observed contracts): the event
  identifier 0x421dc00, the error drop glue (0x2436940 central, 0x5951270 timed/recording), the supply snapshot
  behind slot 0x64e5bc8, the proposal creator behind slot 0x64e5bd0, the allocator, memcpy and the deallocator.
  Every copy must give the same row;
* corruption controls: each patched byte of the central copy must change its table.

Without --write the derived table must equal cases.tsv byte for byte; --write regenerates it.
Standard library only.

    python3 research/work-items/RE-010-node115-gov-propose-entry/verify.py [--write]
"""

import argparse
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (  # noqa: E402
    HEAP_BASE, R8, RAX, RCX, RDI, RDX, RSI, RSP, SHA256, Halt, Machine, decode_range, load_image,
)

TABLE = HERE / "cases.tsv"
SIZE = 1154
EVENT_ID = 0x421DC00
# label, start, error drop glue, mode byte offset, staking offset (the recording copy reads a second state layout)
COPIES = (("central", 0x2484830, 0x2436940, 0xB9A, 0xD88), ("timed", 0x59DAA80, 0x5951270, 0xB9A, 0xD88),
          ("recording", 0x59DAF10, 0x5951270, 0x170A, 0x18F8))
SUPPLY_SLOT, CREATE_SLOT = 0x64E5BC8, 0x64E5BD0
ALLOC_SLOT, ALLOC_ERROR_SLOT, DEALLOC_SLOT, MEMCPY_SLOT = 0x64DF480, 0x64DF498, 0x64DF4A0, 0x64DF508
RELATIVE = {SUPPLY_SLOT: 0x3C47B60, CREATE_SLOT: 0x3C348B0, ALLOC_SLOT: 0x6355830, ALLOC_ERROR_SLOT: 0x141E264,
            DEALLOC_SLOT: 0x635DE30}
MEMCPY_STUB = 0x7700000100   # synthetic import address: slot 0x64df508 is an import, not a RELATIVE slot
# Raw bytes of the central copy that carry the claims (address: hex).
WITNESS = {
    0x2484844: "0fb6a9 9a0b0000",          # movzbl 0xb9a(%rcx),%ebp      mode byte
    0x248484B: "4080fd03",                 # cmp $0x3,%bpl                mode 3 ...
    0x2484851: "66c743109100",             # movw $0x91,0x10(%rbx)        ... refuses 0x91
    0x2484862: "833901",                   # cmpl $0x1,(%rcx)             identifier only when the word is 1
    0x2484871: "498b4c2408",               # mov 0x8(%r12),%rcx           b = state +8
    0x2484876: "498b542428",               # mov 0x28(%r12),%rdx          a = state +0x28
    0x2484884: "4531c0",                   # xor %r8d,%r8d                c = 0
    0x2484887: "e87493d901",               # call 0x421dc00
    0x2484894: "41 80bc2480000000 00",     # cmpb $0x0,0x80(%r12)         native token present byte
    0x248489D: "66c78424f00000000a01",     # movw $0x10a,0xf0(%rsp)       eager 0x10a error
    0x2484923: "ff159f120604",             # call *0x64e5bc8              supply snapshot
    0x248492E: "3da2010000",               # cmp $0x1a2,%eax
    0x2484948: "4983fd64",                 # cmp $0x64,%r13               title length above 100 ...
    0x2484952: "66c743105801",             # movw $0x158,0x10(%rbx)       ... 0x158
    0x2484A45: "4981ffe8030000",           # cmp $0x3e8,%r15              description above 1000 ...
    0x2484A7F: "4981ffe8030000",           # (same, empty-title path)
    0x2484B11: "0fb64059",                 # movzbl 0x59(%rax),%eax       payload +0x59 -> proposal +0x79
    0x2484BC3: "ff1507100604",             # call *0x64e5bd0              create proposal
    0x2484BC9: "66817c2460a201",           # cmpw $0x1a2,0x60(%rsp)
    0x2484BED: "c6030b",                   # movb $0xb,(%rbx)             reply tag 0xb with the identifier
}
CONTROLS = (
    ("mode_gate_4", 0x248484E, 0x03, 0x04),               # cmp $0x3,%bpl -> $0x4
    ("identifier_word_2", 0x2484864, 0x01, 0x02),         # cmpl $0x1,(%rcx) -> $0x2
    ("native_branch_inverted", 0x24848A7, 0x75, 0x74),    # jne -> je (identifier path)
    ("title_limit_101", 0x248494B, 0x64, 0x65),           # cmp $0x64 -> $0x65
    ("description_limit_1001", 0x2484A48, 0xE8, 0xE9),    # cmp $0x3e8 -> $0x3e9 (non-empty title path)
    ("category_reads_0x58", 0x2484B14, 0x59, 0x58),       # movzbl 0x59(%rax) -> 0x58(%rax)
    ("success_tag_0xc", 0x2484BEF, 0x0B, 0x0C),           # movb $0xb -> $0xc
)

OUT, PAYLOAD, USER_AT, STATE = HEAP_BASE + 0x100, HEAP_BASE + 0x200, HEAP_BASE + 0x300, HEAP_BASE + 0x1000
TITLE_SRC, DESC_SRC, VEC_AT, ALLOC_AREA = HEAP_BASE + 0x3000, HEAP_BASE + 0x4000, HEAP_BASE + 0x5000, HEAP_BASE + 0x10000
USER = bytes(range(0x31, 0x45))
TIME = bytes.fromhex("2c4d00006552000000652dcd")   # 12 bytes at state +0x60
WORD_A, WORD_B, TOKEN, TOTAL, CATEGORY = 0x1122334455667788, 0x99AABBCC, 0x96, 987654321, 1
ID_BYTES = bytes(range(0xA0, 0xC0))
SUPPLY_ERROR, CREATE_ERROR = 0xC3, 0x112
FILL = bytes((0x40 + i) & 0xFF for i in range(0x70))

# name, mode, identifier word, native present, supply ok, title length, description length, held rows, create ok
SCENARIOS = [
    ("mode3", 3, 1, 1, 1, 5, 5, 2, 1),
    ("mode3_no_native_supply_error", 3, 1, 0, 0, 101, 1001, 2, 1),
    ("no_native_supply_error", 2, 1, 0, 0, 101, 1001, 2, 1),
    ("no_native_id", 2, 1, 0, 1, 5, 5, 2, 1),
    ("no_native_zero", 2, 0, 0, 1, 5, 5, 2, 1),
    ("supply_error", 2, 1, 1, 0, 101, 1001, 2, 1),
    ("title0", 2, 1, 1, 1, 0, 5, 2, 1),
    ("title99", 2, 1, 1, 1, 99, 5, 2, 1),
    ("title100", 2, 1, 1, 1, 100, 5, 2, 1),
    ("title101", 2, 1, 1, 1, 101, 5, 2, 1),
    ("title101_desc1001", 2, 1, 1, 1, 101, 1001, 2, 1),
    ("desc0", 2, 1, 1, 1, 5, 0, 2, 1),
    ("desc999", 2, 1, 1, 1, 5, 999, 2, 1),
    ("desc1000", 2, 1, 1, 1, 5, 1000, 2, 1),
    ("desc1001", 2, 1, 1, 1, 5, 1001, 2, 1),
    ("title0_desc1001", 2, 1, 1, 1, 0, 1001, 2, 1),
    ("held_empty", 2, 1, 1, 1, 5, 5, 0, 1),
    ("zero_id_mode0", 0, 0, 1, 1, 5, 5, 1, 1),
    ("mode1", 1, 1, 1, 1, 50, 1000, 1, 1),
    ("create_error", 2, 1, 1, 1, 5, 5, 2, 0),
]
HEADER = ("scenario\tmode\tid_word\tnative\tsupply_ok\ttitle_len\tdesc_len\theld\tcreate_ok\treply\terror\tstale"
          "\tevent_args\tsupply_args\tproposal\tallocs\tdeallocs")


def run(image, copy, scenario, patches=None):
    _, start, drop, mode_at, staking_at = copy
    name, mode, word, native, supply_ok, tlen, dlen, held, create_ok = scenario
    m = Machine(image, patches)
    m.memory.reset()
    put = m.memory.put_bytes
    w = m.memory.write
    rd = m.memory.read
    for slot, target in RELATIVE.items():
        m.memory.statics[slot] = target
    m.memory.statics[MEMCPY_SLOT] = MEMCPY_STUB
    log = {"event": "-", "supply": "-", "proposal": "-", "allocs": [], "deallocs": [], "drops": []}
    heap = [ALLOC_AREA]

    def event(mm):
        log["event"] = "%d,%#x,%#x,%d" % (mm.regs[RSI] & 0xFF, mm.regs[RDX], mm.regs[RCX], mm.regs[R8])
        put(mm.regs[RDI], ID_BYTES)

    def dropped(mm):
        log["drops"].append(rd(mm.regs[RDI], 2))

    def supply(mm):
        log["supply"] = "+%#x,%#x,+%#x,%s" % (mm.regs[RSI] - STATE, mm.regs[RDX], mm.regs[RCX] - STATE,
                                               "staking" if mm.regs[R8] == STATE + staking_at else "other")
        out = mm.regs[RDI]
        if supply_ok:
            put(out, bytes(0x70))
            w(out, 2, 0x1A2)
            w(out + 8, 8, held)                      # held rows: capacity
            w(out + 0x10, 8, VEC_AT if held else 8)  # pointer (dangling when empty)
            w(out + 0x18, 8, held)                   # length
            w(out + 0x30, 8, TOTAL)
        else:
            put(out, FILL)
            w(out, 2, SUPPLY_ERROR)

    def alloc(mm):
        size = mm.regs[RDI]
        log["allocs"].append(size)
        mm.regs[RAX] = heap[0]
        heap[0] += (size + 15) & ~15

    def memcpy(mm):
        m.memory.copy(mm.regs[RDI], mm.regs[RSI], mm.regs[RDX])
        mm.regs[RAX] = mm.regs[RDI]

    def dealloc(mm):
        ptr = mm.regs[RDI]
        tag = "vec" if ptr == VEC_AT else ("heap+%#x" % (ptr - ALLOC_AREA))
        log["deallocs"].append("%s:%d:%d" % (tag, mm.regs[RSI], mm.regs[RDX]))

    def create(mm):
        p = mm.regs[RDX]
        title = m.memory.bytes_at(rd(p + 8, 8), rd(p + 0x10, 8)) if rd(p + 0x10, 8) else b""
        desc = m.memory.bytes_at(rd(p + 0x20, 8), rd(p + 0x28, 8)) if rd(p + 0x28, 8) else b""
        fields = [
            "staking=" + ("yes" if mm.regs[RSI] == STATE + staking_at else "other"),
            "title=%d/%d/%s" % (rd(p, 8), rd(p + 0x10, 8), "copy" if title == b"t" * tlen else "BAD"),
            "desc=%d/%d/%s" % (rd(p + 0x18, 8), rd(p + 0x28, 8), "copy" if desc == b"d" * dlen else "BAD"),
            "id=" + ("event" if m.memory.bytes_at(p + 0x30, 32) == ID_BYTES else
                     "zero" if m.memory.bytes_at(p + 0x30, 32) == bytes(32) else "other"),
            "total=%d" % rd(p + 0x50, 8),
            "time=" + ("state" if m.memory.bytes_at(p + 0x58, 12) == TIME else "other"),
            "user=" + ("caller" if m.memory.bytes_at(p + 0x64, 20) == USER else "other"),
            "mode=%d" % rd(p + 0x78, 1),
            "category=%d" % rd(p + 0x79, 1),
        ]
        log["proposal"] = ",".join(fields)
        out = mm.regs[RDI]
        if create_ok:
            w(out, 2, 0x1A2)
        else:
            put(out, FILL)
            w(out, 2, CREATE_ERROR)

    m.calls = {EVENT_ID: event, drop: dropped}
    m.slots = {RELATIVE[SUPPLY_SLOT]: supply, RELATIVE[CREATE_SLOT]: create, RELATIVE[ALLOC_SLOT]: alloc,
               RELATIVE[DEALLOC_SLOT]: dealloc, MEMCPY_STUB: memcpy}
    # Inputs: the payload (title and description strings, category byte), the caller and the exchange state.
    put(TITLE_SRC, b"t" * tlen)
    put(DESC_SRC, b"d" * dlen)
    put(PAYLOAD, bytes(0x60))
    for at, (src, length) in ((0, (TITLE_SRC, tlen)), (0x18, (DESC_SRC, dlen))):
        w(PAYLOAD + at, 8, length + 3)                       # capacity differs from the length on purpose
        w(PAYLOAD + at + 8, 8, src)
        w(PAYLOAD + at + 0x10, 8, length)
    w(PAYLOAD + 0x59, 1, CATEGORY)
    put(USER_AT, USER)
    put(STATE, bytes(0x1A00))
    w(STATE, 4, word)
    w(STATE + 8, 8, WORD_B)
    w(STATE + 0x28, 8, WORD_A)
    put(STATE + 0x60, TIME)
    w(STATE + 0x80, 1, native)
    w(STATE + 0x88, 8, TOKEN)
    w(STATE + mode_at, 1, mode)
    put(OUT, bytes([0xEE]) * 0x80)
    ret = m.run(start, {RDI: OUT, RSI: PAYLOAD, RDX: USER_AT, RCX: STATE})
    if ret != OUT:
        raise Halt("return value is not the reply pointer")
    tag = rd(OUT, 1)
    error = stale = "-"
    if tag == 0x0F:
        code = rd(OUT + 0x10, 2)
        error = "%#x" % code
        body = m.memory.bytes_at(OUT + 0x10, 0x70)
        if code in (SUPPLY_ERROR, CREATE_ERROR):
            stale = "copied" if body[2:] == FILL[2:] else "partial"
        elif code == 0x158:
            p = rd(OUT + 0x18, 8)
            stale = {PAYLOAD: "payload+0", PAYLOAD + 0x18: "payload+0x18"}.get(p, "%#x" % p)
        else:
            stale = "-"
        reply = "error"
    elif tag == 0x0B:
        got = m.memory.bytes_at(OUT + 1, 32)
        reply = "proposed:" + ("event" if got == ID_BYTES else "zero" if got == bytes(32) else "other")
    else:
        reply = "tag%#x" % tag
    if log["drops"] not in ([], [0x10A]):
        raise Halt("unexpected drop %r" % log["drops"])
    return [name, str(mode), str(word), str(native), str(supply_ok), str(tlen), str(dlen), str(held),
            str(create_ok), reply, error, stale, log["event"], log["supply"], log["proposal"],
            ",".join(map(str, log["allocs"])) or "-", ",".join(log["deallocs"]) or "-"]


def table(image, copy, patches=None):
    lines = [HEADER]
    for scenario in SCENARIOS:
        try:
            lines.append("\t".join(run(image, copy, scenario, patches)))
        except Halt as e:
            lines.append("%s\thalt:%s" % (scenario[0], e))
    return "\n".join(lines) + "\n"


def shape(row, index, swap=False, moved=None):
    """Instruction without call targets and rip displacements, branch targets as instruction indices; optionally
    with spill slots rsp+0 and rsp+8 swapped or state displacements moved."""
    if row.op == "call":
        return ("call",)
    if row.op in ("jcc", "jmp"):
        return (row.op, row.cc, index.get(row.target, "outside"))

    def operand(o):
        if o is None or row.rip_at is not None and o[0] == "m":
            return "rip" if o is not None else None
        if swap and o[0] == "m" and o[1] == RSP and o[2] is None and o[4] in (0, 8):
            return o[:4] + (8 - o[4],) + o[5:]
        if moved and o[0] == "m" and o[4] in moved and o[1] != RSP:
            return o[:4] + (moved[o[4]],) + o[5:]
        return o
    return (row.op, operand(row.a), operand(row.b), row.width, row.cc, row.imm_size)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = load_image()
    print("target", SHA256)
    for _, start, *_ in COPIES:
        s, e = image.exact_fde(start)
        if e - s != SIZE:
            raise SystemExit("FDE size %#x: %d" % (s, e - s))
    print("FDE extents: 0x2484830, 0x59daa80, 0x59daf10 each %d bytes" % SIZE)
    rel = image.relative()
    for slot, target in RELATIVE.items():
        if rel.get(slot) != target:
            raise SystemExit("slot %#x -> %#x, expected %#x" % (slot, rel.get(slot, 0), target))
    if MEMCPY_SLOT in rel:
        raise SystemExit("memcpy slot unexpectedly RELATIVE")
    print("RELATIVE slots:", ", ".join("%#x->%#x" % kv for kv in RELATIVE.items()))
    blob = image.blob
    for va, hexes in WITNESS.items():
        want = bytes.fromhex(hexes.replace(" ", ""))
        off = image.offset(va)
        if blob[off:off + len(want)] != want:
            raise SystemExit("witness bytes differ at %#x" % va)
    print("witness instructions:", len(WITNESS))
    # The three copies: same instruction sequence outside call/rip displacements and the [rsp]/[rsp+8] spill swap.
    seqs = []
    for label, start, drop, *_ in COPIES:
        rows = decode_range(image, start, start + SIZE)
        calls = sorted({r.target for r in rows if r.op == "call"})
        if calls != sorted({EVENT_ID, drop, 0x63F0A50}):
            raise SystemExit("%s direct calls %s" % (label, [hex(c) for c in calls]))
        seqs.append(rows)
    index = [{r.va: i for i, r in enumerate(rows)} for rows in seqs]
    if not len(seqs[0]) == len(seqs[1]) == len(seqs[2]):
        raise SystemExit("instruction counts differ")
    swapped = relocated = 0
    for other in (1, 2):
        for a, b in zip(seqs[0], seqs[other]):
            moved = {COPIES[0][3]: COPIES[other][3], COPIES[0][4]: COPIES[other][4]}
            if shape(a, index[0]) == shape(b, index[other]):
                continue
            if shape(a, index[0], moved=moved) == shape(b, index[other]):
                relocated += 1
                continue
            if shape(a, index[0], swap=True) == shape(b, index[other]):
                swapped += 1
                continue
            raise SystemExit("copy %s differs at %#x / %#x" % (COPIES[other][0], a.va, b.va))
    print("instructions per copy: %d; equal outside call/rip/branch fields except %d [rsp]<->[rsp+8] spill swaps per"
          " copy and %d state displacements (0xb9a->0x170a, 0xd88->0x18f8) in the recording copy"
          % (len(seqs[0]), swapped // 2, relocated))
    derived = {}
    for copy in COPIES:
        derived[copy[0]] = table(image, copy)
    if not (derived["central"] == derived["timed"] == derived["recording"]):
        raise SystemExit("copies disagree on the vectors")
    text = derived["central"]
    if "halt:" in text or "BAD" in text:
        raise SystemExit("a scenario halted or copied wrong bytes:\n" + text)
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
