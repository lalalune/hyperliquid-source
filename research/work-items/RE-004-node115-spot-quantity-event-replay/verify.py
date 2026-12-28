#!/usr/bin/env python3
"""RE-004 #3908: machine replay of node #115 spot quantity routing and the batch clock.

Reads the pinned ELF as data and interprets its instructions with tools/x86_115.py. The
captured binary is never executed.

* Event body 0x2d301b0 runs from its entry to its return (or to the to_string panic). The
  descriptor helpers 0x2dba200/0x2423d30, the key text producers (slot 0x64e80f0, call
  0x25f77a0), the overflow diagnostic (slot 0x64e4ea8), the continuation 0x2d30eb0, the
  converter 0x2a81550, the vector grow slot 0x64e4f88, memcpy (slot 0x64df508), the removal
  0x2d2d020, the error drop 0x2df6730 and the panic slot 0x64df6a0 are recording stubs that
  return (the panic stub stops the run). The VecDeque search 0x24cd630 runs from its own
  bytes. Each case lays out a ring (including the physical split) or a B-tree of 104-byte
  values, an event, 648-byte rows, the 20-byte account, the context clock and the output
  vector of 712-byte records. Coverage is measured with Machine.seen; only the ud2 at
  0x2d307c7 (after the diverging panic call) and the LSDA landing pads [0x2d307c9, 0x2d3082e)
  stay uninterpreted.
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
REMOVE, DROP = 0x2d2d020, 0x2df6730
FDE = {EVENT: 0x2d3082e, SEARCH: 0x24cd74b, PREP: 0x2dba5d8, DESCRIBE: 0x2423e7c,
       AFTER: 0x2d3152e, KEY_TEXT: 0x25f79ea, CONVERT: 0x2a81a68, PRODUCER: 0x2d3764c,
       REMOVE: 0x2d2d959, DROP: 0x2df6918}
FMT_SLOT, DIAG_SLOT, PANIC_SLOT, GROW_SLOT = 0x64e80f0, 0x64e4ea8, 0x64df6a0, 0x64e4f88
SLOTS = {FMT_SLOT: 0x41c9b70, DIAG_SLOT: 0x4524e40, PANIC_SLOT: 0x1680c30, GROW_SLOT: 0x5962310}
FORMAT, DIAG, PANIC, GROW = SLOTS[FMT_SLOT], SLOTS[DIAG_SLOT], SLOTS[PANIC_SLOT], SLOTS[GROW_SLOT]
# memcpy is imported: slot 0x64df508 carries R_X86_64_GLOB_DAT against dynamic symbol memcpy.
MEMCPY_SLOT, MEMCPY = 0x64df508, 0x7EC0000000
# Diagnostic Location arguments: running sums (multi-row) and the two destination stores.
LOC_SUM_A, LOC_SUM_F, LOC_DST_A, LOC_DST_F = 0x642d228, 0x642d3e0, 0x64374f8, 0x6432f40
# to_string expect: message, length, fmt::Error Debug vtable, Location (alloc string.rs).
PANIC_MSG, PANIC_LEN, PANIC_VTABLE, PANIC_LOC = 0x616dd3, 0x37, 0x6451a00, 0x6451310
STRING_WRITE_VTABLE, FORMAT_OPTIONS = 0x64512e0, 0x60000020
CLOCK_START, CLOCK_END = 0x2d36d3d, 0x2d36ddf
CALLS = [(0x2d301ee, PREP), (0x2d301f6, DESCRIBE), (0x2d3027f, SEARCH), (0x2d3042c, AFTER),
         (0x2d30443, KEY_TEXT), (0x2d30479, CONVERT), (0x2d305ab, REMOVE), (0x2d30629, DROP)]
# RIP-relative slot calls (ff 15 disp32) in the body.
SLOT_CALLS = [(0x2d30347, FMT_SLOT), (0x2d3056b, GROW_SLOT), (0x2d3058a, MEMCPY_SLOT),
              (0x2d30767, DIAG_SLOT), (0x2d30789, DIAG_SLOT), (0x2d307c1, PANIC_SLOT)]
RECORD, RECORD_TAG = 0x2c8, 4
UD2, LANDING = 0x2d307c7, (0x2d307c9, 0x2d3082e)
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
    (0x2d3047e, "488b4c2430"),  # mov rcx,[rsp+0x30] | account (second argument)
    (0x2d30483, "8b4110"),  # mov eax,[rcx+0x10] | account bytes 16..20
    (0x2d3049b, "498b4560"),  # mov rax,[r13+0x60] | context clock date and seconds
    (0x2d304a7, "418b4568"),  # mov eax,[r13+0x68] | context clock nanoseconds
    (0x2d30549, "4c89bc2478010000"),  # mov [rsp+0x178],r15 | key at record +0x98
    (0x2d30551, "48c78424e000000004000000"),  # mov qword [rsp+0xe0],4 | record tag
    (0x2d3055d, "498b5c2410"),  # mov rbx,[r12+0x10] | vector length
    (0x2d30562, "493b1c24"),  # cmp rbx,[r12] | length == capacity -> grow
    (0x2d30571, "4869fbc8020000"),  # imul rdi,rbx,0x2c8 | record stride 712
    (0x2d30585, "bac8020000"),  # mov edx,0x2c8 | memcpy length
    (0x2d30593, "49895c2410"),  # mov [r12+0x10],rbx | length + 1
    (0x2d305a0, "488b742440"),  # mov rsi,[rsp+0x40] | removal owner
    (0x2d305a5, "4889ea"),  # mov rdx,rbp | removal account
    (0x2d305a8, "4c89f9"),  # mov rcx,r15 | removal key
    (0x2d305b0, "83bc24e000000001"),  # cmp dword [rsp+0xe0],1 | error result -> drop
    (0x2d30624, "488d7c2460"),  # lea rdi,[rsp+0x60] | dropped error payload
    (0x2d307bc, "be37000000"),  # mov esi,0x37 | panic message length
    (0x2d307c7, "0f0b"),  # ud2 | no fallthrough into the landing pads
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
    "grow test jne -> je": {0x2d30566: 0x74},
    "error drop test jne -> je": {0x2d305b9: 0x84},
    "record tag 4 -> 5": {0x2d30559: 0x05},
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
VECBUF, GROWN = H + 0x10000, H + 0x14000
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

def dynamic_symbol(image, slot):
    """(relocation type, symbol name) of the .rela.dyn row for `slot`."""
    dynsym, dynstr = image.named[".dynsym"], image.named[".dynstr"]
    rows = [(kind, sym) for at, kind, _, sym in image.relocations() if at == slot]
    require(len(rows) == 1, "one dynamic relocation for %#x" % slot)
    kind, sym = rows[0]
    name_at = struct.unpack_from("<I", image.blob, dynsym["offset"] + 24 * sym)[0]
    start = dynstr["offset"] + name_at
    return kind, bytes(image.blob[start:image.blob.index(b"\0", start)]).decode()


def landing_pads(image, start, end):
    """Call-site rows of the FDE's LSDA (ULEB call sites, as emitted for this binary)."""
    _, fdes = x.eh_frame_records(image.blob, image.sections)
    lsda = [f["lsda"] for f in fdes if f["start"] == start]
    require(len(lsda) == 1 and lsda[0] is not None, "one LSDA for %#x" % start)
    pos = image.offset(lsda[0])

    def uleb(at):
        value = shift = 0
        while True:
            byte = image.blob[at]
            at += 1
            value |= (byte & 0x7F) << shift
            shift += 7
            if byte < 0x80:
                return value, at

    # LPStart omitted (0xff); type table omitted (0xff) or indirect pcrel sdata4 (0x9b) with a
    # ULEB offset; call sites ULEB128 (0x01).
    require(image.blob[pos] == 0xFF and image.blob[pos + 1] in (0xFF, 0x9B), "LSDA header encodings")
    pos = uleb(pos + 2)[1] if image.blob[pos + 1] == 0x9B else pos + 2
    require(image.blob[pos] == 1, "LSDA call-site encoding")
    size, pos = uleb(pos + 1)
    rows, stop = [], pos + size
    while pos < stop:
        site, pos = uleb(pos)
        length, pos = uleb(pos)
        landing, pos = uleb(pos)
        action, pos = uleb(pos)
        require(site + length <= end - start and landing < end - start, "LSDA row outside the FDE")
        rows.append((start + site, start + site + length, start + landing if landing else None, action))
    require(pos == stop, "LSDA call-site table length")
    return lsda[0], rows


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
    require(dynamic_symbol(image, MEMCPY_SLOT) == (6, "memcpy"), "memcpy GLOB_DAT slot")
    facts["slots"][hex(MEMCPY_SLOT)] = "R_X86_64_GLOB_DAT memcpy"
    for va, dest in CALLS:
        require(blob_at(image, va, 1) == b"\xe8", "call opcode %#x" % va)
        require(va + 5 + struct.unpack("<i", blob_at(image, va + 1, 4))[0] == dest, "call %#x" % va)
    facts["calls"] = {hex(v): hex(d) for v, d in CALLS}
    for va, slot in SLOT_CALLS:
        require(blob_at(image, va, 2) == b"\xff\x15", "slot call opcode %#x" % va)
        require(va + 6 + struct.unpack("<i", blob_at(image, va + 2, 4))[0] == slot, "slot call %#x" % va)
    facts["slot_calls"] = {hex(v): hex(s) for v, s in SLOT_CALLS}
    for va, want in ANCHORS:
        require(blob_at(image, va, len(want) // 2).hex() == want, "anchor %#x" % va)
    facts["anchors"] = len(ANCHORS)
    facts["diagnostic_locations"] = {hex(v): list(image.location(v, rel))
                                     for v in (LOC_SUM_A, LOC_SUM_F, LOC_DST_A, LOC_DST_F)}
    message = blob_at(image, PANIC_MSG, PANIC_LEN).decode()
    require(message == "a Display implementation returned an error unexpectedly", "panic message")
    facts["panic"] = {"message": message, "location": list(image.location(PANIC_LOC, rel)),
                      "error_vtable_fmt": hex(rel.get(PANIC_VTABLE + 24, 0))}
    # Landing pads: every LSDA landing lies in LANDING, and no instruction before it branches
    # there; 0x2d307c7 is ud2, so the range is entered only by the unwinder.
    lsda, rows = landing_pads(image, EVENT, FDE[EVENT])
    pads = sorted({r[2] for r in rows if r[2] is not None})
    require(pads and all(LANDING[0] <= p < LANDING[1] for p in pads) and pads[0] == LANDING[0],
            "landing pads %s" % [hex(p) for p in pads])
    va = EVENT
    while va < LANDING[0]:
        row = x.decode(lambda a, n: blob_at(image, a, n), va)
        require(row.target is None or row.op not in ("jcc", "jmp", "call") or
                not LANDING[0] <= row.target < LANDING[1], "normal branch into a landing pad at %#x" % va)
        va = row.next
    require(va == LANDING[0], "decode reaches the landing range")
    facts["lsda"] = {"address": hex(lsda), "call_sites": [[hex(a), hex(b), hex(c) if c else None, d]
                                                         for a, b, c, d in rows],
                     "landing_pads": [hex(p) for p in pads]}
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

def machine(image, patches=None):
    m = x.Machine(image, patches)
    for slot, target in SLOTS.items():
        m.memory.statics[slot] = target
    m.memory.statics[MEMCPY_SLOT] = MEMCPY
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


def interpret(m, case, rng_layout, tail):
    """Run 0x2d301b0 for one case; return (route, sel, after48, after56, diag, calls)."""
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
    mem.put_bytes(ARG2, tail["account"])
    mem.put_bytes(CTX + 0x60, tail["clock"])
    old = [old_record(k) for k in range(tail["len"])]
    for k, raw in enumerate(old):
        mem.put_bytes(VECBUF + k * RECORD, raw)
    for k, word in enumerate((tail["cap"], VECBUF, tail["len"])):
        mem.write(OUTV + 8 * k, 8, word)
    diag, log, state = [], [], {}

    def vector():
        return [mem.read(OUTV + 8 * k, 8) for k in range(3)]

    def describe(mm):
        require(mm.regs[x.RDI] == mm.regs[x.RSP] + 8 + 0xe0, "descriptor argument")
        state["rsp"] = mm.regs[x.RSP] + 8
        mm.regs[x.RAX] = DESC

    def prep(mm):
        require(mm.regs[x.RSI] == ARG1 + 0x18 and mm.regs[x.RDX] == ARG2, "prep arguments")

    def key_text(mm):
        require(mm.regs[x.RSI] == EVT and mm.regs[x.RDX] & 0xFFFFFFFF == 0, "key text arguments")
        out = mm.regs[x.RDI]
        require(out == state["rsp"] + 0xe0, "key text output")
        for k, word in enumerate(tail["text_key"]):
            mem.write(out + 8 * k, 8, word)
        state["text"] = tail["text_key"]

    def fmt(mm):
        # Slot call: no return address, so RSP is the body's frame. RSI is the Formatter.
        require(mm.regs[x.RDI] == EVT + 8, "format argument")
        formatter = mm.regs[x.RSI]
        buf = mem.read(formatter, 8)
        require(formatter == mm.regs[x.RSP] + 0xe0 and buf == mm.regs[x.RSP] + 0x60 and
                mem.read(formatter + 8, 8) == STRING_WRITE_VTABLE and
                mem.read(formatter + 16, 8) == FORMAT_OPTIONS, "formatter fields")
        require([mem.read(buf + 8 * k, 8) for k in range(3)] == [0, 1, 0], "String::new before Display")
        if tail["fmt_ok"]:
            for k, word in enumerate(tail["text_fmt"]):
                mem.write(buf + 8 * k, 8, word)
            state["text"] = tail["text_fmt"]
        mm.regs[x.RAX] = 0 if tail["fmt_ok"] else 1

    def diagnostic(mm):
        require(mm.regs[x.RDI] & 0xFF == 0, "diagnostic kind")
        diag.append(mm.regs[x.RSI])

    def panic(mm):
        r = mm.regs
        require((r[x.RDI], r[x.RSI], r[x.RDX], r[x.RCX], r[x.R8]) ==
                (PANIC_MSG, PANIC_LEN, r[x.RSP] + 7, PANIC_VTABLE, PANIC_LOC), "panic arguments")
        log.append("panic")
        raise x.Panicked("to_string")

    def after(mm):
        r = mm.regs
        require((r[x.RDI], r[x.RSI], r[x.RDX], r[x.RCX], r[x.R8]) ==
                (ARG1, ARG2, case["lookup"], CTX, OUTV), "continuation arguments")
        log.append("next")

    def convert(mm):
        r = mm.regs
        require(r[x.RDX] == CTX + 0x90 and r[x.RDI] == state["rsp"] + 0x60, "converter arguments")
        state["input"] = r[x.RSI]
        mem.put_bytes(r[x.RDI], tail["output"])
        log.append("convert")

    def grow(mm):
        require(mm.regs[x.RDI] == OUTV, "grow argument")
        cap, ptr, length = vector()
        require(length == cap, "grow only when full")
        mem.put_bytes(GROWN, mem.bytes_at(ptr, length * RECORD))
        mem.write(OUTV, 8, max(2 * cap, 4))
        mem.write(OUTV + 8, 8, GROWN)
        log.append("grow")

    def memcpy(mm):
        r = mm.regs
        cap, ptr, length = vector()
        require(r[x.RDX] == RECORD and r[x.RSI] == r[x.RSP] + 0xe0 and length < cap and
                r[x.RDI] == ptr + length * RECORD, "memcpy arguments")
        state["record"] = mem.bytes_at(r[x.RSI], RECORD)
        mem.put_bytes(r[x.RDI], state["record"])
        mm.regs[x.RAX] = r[x.RDI]
        log.append("push")

    def remove(mm):
        r = mm.regs
        require((r[x.RDI], r[x.RSI], r[x.RDX], r[x.RCX]) ==
                (state["rsp"] + 0xe0, ARG1, ARG2, case["lookup"]), "removal arguments")
        require(vector()[2] == tail["len"] + 1, "record pushed before the removal")
        mem.write(r[x.RDI], 4, tail["result"])
        if tail["result"] == 1:
            mem.put_bytes(r[x.RDI] + 0x10, tail["error"])
        log.append("remove")

    def drop(mm):
        r = mm.regs
        require(r[x.RDI] == state["rsp"] + 0x60 and mem.bytes_at(r[x.RDI], 0x70) == tail["error"],
                 "dropped error payload")
        log.append("drop")

    m.calls = {PREP: prep, DESCRIBE: describe, KEY_TEXT: key_text, AFTER: after, CONVERT: convert,
               REMOVE: remove, DROP: drop}
    m.slots = {FORMAT: fmt, DIAG: diagnostic, PANIC: panic, GROW: grow, MEMCPY: memcpy}
    args = {x.RDI: ARG1, x.RSI: ARG2, x.RDX: case["lookup"], x.RCX: EVT, x.R8: CTX, x.R9: OUTV}
    try:
        m.run(EVENT, args)
    except x.Panicked:
        require(log == ["panic"], "panic after other calls")
    if "panic" in log:
        kind = "panic"
    elif "convert" in log:
        kind = "convert"
    elif "next" in log:
        kind = "accumulate" if case["tag"] == 418 else "bypass"
        require(case["tag"] in (200, 418), "continuation for tag %d" % case["tag"])
    else:
        kind = "missing"
    sel = None if kind == "missing" else case["keys"].index(case["lookup"])
    if kind == "convert":
        require(state["input"] == addresses[sel], "converter input is not the selected value")
    # 0x2d301b0 itself writes only +48..+64 of the selected value; removal effects belong to the
    # stubbed 0x2d2d020.
    post = []
    for i, at in enumerate(addresses):
        raw = mem.bytes_at(at, VALUE)
        expected = value_bytes(i, case["w48"][i], case["w56"][i])
        if i != sel or kind != "accumulate":
            require(raw == expected, "entry changed")
        else:
            require(raw[:48] + raw[64:] == expected[:48] + expected[64:], "selected bytes outside +48..+64")
        post.append((int.from_bytes(raw[48:56], "little"), int.from_bytes(raw[56:64], "little")))
    # Output vector: one 712-byte tag-4 record after a conversion, nothing otherwise.
    cap, ptr, length = vector()
    if kind == "convert":
        grown = tail["len"] == tail["cap"]
        require((cap, ptr, length) == ((max(2 * tail["cap"], 4), GROWN) if grown else (tail["cap"], VECBUF)) +
                (tail["len"] + 1,), "vector after the push")
        require(log == ["convert"] + ["grow"] * grown + ["push", "remove"] + ["drop"] * (tail["result"] == 1),
                "call order %s" % log)
        record = mem.bytes_at(ptr + tail["len"] * RECORD, RECORD)
        require(record == state["record"] and record == expected_record(case, tail), "pushed record")
    else:
        require((cap, ptr, length) == (tail["cap"], VECBUF, tail["len"]), "vector unchanged")
        require(log == (["next"] if kind in ("accumulate", "bypass") else ["panic"] if kind == "panic" else []),
                "calls %s" % log)
    for k, raw in enumerate(old):
        require(mem.bytes_at(ptr + k * RECORD, RECORD) == raw, "earlier record changed")
    words = post[sel] if sel is not None else (None, None)
    return kind, sel, words[0], words[1], diag, ",".join(log) or "-"


def old_record(k):
    return bytes((0x5A ^ (13 * k + j)) & 0xFF for j in range(RECORD))


def expected_record(case, tail):
    """Tag 4, converter output, text String, key, context clock (+0x60), account; the rest of the
    712 bytes is copied from frame bytes 0x2d301b0 never writes (the interpreter's stack mark)."""
    raw = bytearray([x.STACK_MARK]) * RECORD
    raw[0:8] = RECORD_TAG.to_bytes(8, "little")
    raw[8:0x80] = tail["output"]
    for k, word in enumerate(tail["text_fmt"] if case["tag"] == 200 else tail["text_key"]):
        raw[0x80 + 8 * k:0x88 + 8 * k] = word.to_bytes(8, "little")
    raw[0x98:0xa0] = case["lookup"].to_bytes(8, "little")
    raw[0xa0:0xac] = tail["clock"]
    raw[0xac:0xc0] = tail["account"]
    return bytes(raw)


def tail_inputs(rng, index, fmt_ok=True):
    """Inputs the replay reads after the store lookup; drawn from their own generator."""
    length = rng.choice([0, 0, 1, 2, 3])
    return {
        "len": length, "cap": length if rng.random() < 0.3 else length + rng.randint(1, 2),
        "result": rng.choice([0, 1]), "fmt_ok": fmt_ok,
        "account": bytes((0x30 + 5 * j + index) & 0xFF for j in range(20)),
        "clock": bytes(rng.getrandbits(8) for _ in range(12)),
        "output": bytes((0xC3 + 11 * j + index) & 0xFF for j in range(0x78)),
        "error": bytes((0x6E + 3 * j + index) & 0xFF for j in range(0x70)),
        "text_fmt": (0x5445585400000000 | index, H + 0x1C000 + 32 * (index & 0xFF), 1 + index % 40),
        "text_key": (0x4B45590000000000 | index, H + 0x1E000 + 32 * (index & 0xFF), 2 + index % 37),
    }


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


def spec_calls(case, tail, route):
    """Calls after the lookup, read from the disassembly of [0x2d30419, 0x2d3062e)."""
    if route in ("accumulate", "bypass"):
        return "next"
    if route != "convert":
        return "-"
    return ",".join(["convert"] + ["grow"] * (tail["len"] == tail["cap"]) + ["push", "remove"] +
                    ["drop"] * (tail["result"] == 1))


def tsv_row(case, outcome, tail):
    kind, sel, a48, a56, diag, calls = outcome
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
              kind, "-" if a48 is None else "%x" % a48, "-" if a56 is None else "%x" % a56, str(len(diag)),
              "%d/%d" % (tail["len"], tail["cap"]), calls]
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
    tail_rng = random.Random(args.seed + 3)
    tails = [tail_inputs(tail_rng, i) for i in range(len(cases))]
    m = machine(image)
    lines, routes, diag_locs, call_counts = [], {}, {}, {}
    native = []
    for case, tail in zip(cases, tails):
        got = interpret(m, case, layout_rng, tail)
        want = spec_event(case)
        require(got[:4] == want[:4] and len(got[4]) == want[4],
                "case %d: native %s spec %s" % (len(native), got[:4] + (len(got[4]),), want))
        require(got[5] == spec_calls(case, tail, got[0]), "case %d: calls %s" % (len(native), got[5]))
        for loc in got[4]:
            diag_locs[hex(loc)] = diag_locs.get(hex(loc), 0) + 1
        for call in got[5].split(","):
            call_counts[call] = call_counts.get(call, 0) + 1
        native.append(got)
        key = "%s/%s" % (case["store"], got[0])
        routes[key] = routes.get(key, 0) + 1
        lines.append(tsv_row(case, got, tail))
    # Display error: the tag-200 conversions again, with the formatter returning AL = 1.
    panic_rng = random.Random(args.seed + 4)
    panics = 0
    for case, tail, got in zip(cases, tails, native):
        if got[0] == "convert" and case["tag"] == 200:
            failed = interpret(m, case, panic_rng, dict(tail, fmt_ok=False))
            require(failed[0] == "panic" and failed[5] == "panic" and not failed[4], "Display error path")
            panics += 1
    rows = x.decode_range(image, EVENT, FDE[EVENT])
    gaps = []
    for row in rows:
        if row.va in m.seen:
            continue
        if gaps and gaps[-1][1] == row.va:
            gaps[-1][1] = row.next
        else:
            gaps.append([row.va, row.next])
    # Only the ud2 after the diverging panic call and the landing pads stay uninterpreted.
    require(gaps == [[UD2, LANDING[1]]], "uninterpreted ranges %s" % [[hex(a), hex(b)] for a, b in gaps])
    interpreted = {"instructions": [sum(r.va in m.seen for r in rows), len(rows)],
                   "bytes": [sum(r.size for r in rows if r.va in m.seen), sum(r.size for r in rows)],
                   "uninterpreted": [[hex(a), hex(b)] for a, b in gaps], "display_error_cases": panics}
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
        for case, tail, base in zip(cases, tails, native):
            try:
                got = interpret(pm, case, prng, tail)
            except (Exception, SystemExit) as exc:  # noqa: BLE001  a patch may break a layout or invariant check
                got = ("error", str(exc), None, None, None, None)
            changed += (got[:4], got[5]) != (base[:4], base[5])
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
              "# vector: output vector length/capacity before the event. calls: stubbed calls after the lookup, in order\n"
              "# (next = 0x2d30eb0; convert = 0x2a81550; grow = slot 0x64e4f88; push = memcpy of the 712-byte record;\n"
              "# remove = 0x2d2d020(owner, account, key); drop = 0x2df6730 on an error result).\n"
              "store\tlayout\tkeys\tlookup\ttag\tword\trows\tsel\tbefore48\tbefore56\troute\tafter48\tafter56\tdiag\t"
              "vector\tcalls\n")
    event_text = header + "\n".join(lines) + "\n"
    clock_text = ("# RE-004 #3908 clock vectors from machine replay of #115 [0x2d36d3d,0x2d36ddf); hex fields.\n"
                  "packed\tseconds\tnanos\tms\n" + "\n".join(clock_lines) + "\n")
    records = {
        "target": TARGET,
        "seed": args.seed,
        "static": facts,
        "event": {"cases": len(cases), "routes": dict(sorted(routes.items())), "coverage": coverage,
                  "interpreted": interpreted, "calls": dict(sorted(call_counts.items())),
                  "diagnostic_calls": dict(sorted(diag_locs.items())), "patch_effects": patch_effects,
                  "mutant_effects": mutant_effects,
                  "vectors_sha256": hashlib.sha256(event_text.encode()).hexdigest()},
        "clock": {"cases": len(clock_rows), "coverage": clock_cover, "patch_effects": clock_patch_effects,
                  "mutant_effects": clock_mutants,
                  "vectors_sha256": hashlib.sha256(clock_text.encode()).hexdigest()},
    }
    text = json.dumps(records, indent=1, sort_keys=True) + "\n"
    if args.check:
        require(EVENT_TSV.read_text(encoding="utf-8") == event_text, "event vectors differ from the committed file")
        require(CLOCK_TSV.read_text(encoding="utf-8") == clock_text, "clock vectors differ from the committed file")
        require(RECORDS.read_text(encoding="utf-8") == text, "records differ from the committed file")
        print("verify: committed vectors and records reproduced")
    else:
        EVENT_TSV.write_text(event_text, encoding="utf-8")
        CLOCK_TSV.write_text(clock_text, encoding="utf-8")
        RECORDS.write_text(text, encoding="utf-8")
    print(json.dumps({"event": records["event"], "clock": records["clock"]}, indent=1, sort_keys=True))


if __name__ == "__main__":
    main()
