#!/usr/bin/env python3
"""RE-005 (#3917): the end-of-block drain flag of node #115, interpreted, and the path of the drain's state pointer.

Interprets the window 0x5488d7f..0x5488ed4 of 0x5486720 and its panic path 0x5489204 with tools/x86_115.py on a
grid of freeze tags, freeze heights and block heights, plus (height, freeze) pairs across 2^32 that separate the
64-bit compares from 32-bit ones. Checks FDE extents, slots, relocation symbols, direct-call censuses and pinned
instruction bytes along the state pointer's path, the four references to the global byte 0x64ffe51, and that byte
patches change the rows. Writes nothing unless --write is given. The node binary is read as bytes and never executed.
"""
import argparse
import json
import pathlib
import re
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (HEAP_BASE, RCX, RDI, RDX, RSI, R8, SHA256, STACK_TOP, Halt, Machine, Memory,  # noqa: E402
                     Panicked, load_image)

WINDOW, STOP = 0x5488D7F, 0x5488ED4      # rbp = [rsp+8] .. the instruction after the frozen-byte store
DRAIN_SLOT, DRAIN = 0x64EBC78, 0x51FD0D0
PANIC_SLOT, PANIC = 0x64DF730, 0x1680E60
HELPERS = (0x5AFA1F0, 0x5AFA030)
COLLECTOR = 0x51FA7A0
GLOBALS = 0x64FFE50                      # flush byte 0x64ffe50, frozen byte 0x64ffe51 (.bss)
MESSAGE, MESSAGE_LEN, LOCATION = 0x929B14, 0x3E, 0x64AA278
ASSERTION = "assertion failed: freeze_height >= self.locus.context.height()"
EXPECTED_PANIC = ASSERTION + "@l1/src/exchange/exchange.rs:607:17"
MIN = 1 << 63
MAX = (1 << 64) - 1

FDE_ENDS = {0x5486720: 0x54897E0, 0x5A06600: 0x5A07EB6, 0x56186C0: 0x56187A0, 0x4FCB590: 0x4FCBE58,
            0x5A6BFB0: 0x5A6C8EC, 0x548CE30: 0x548D8BD, 0x150B310: 0x150BAAF, 0x2C71EB0: 0x2C74A69,
            0x54897E0: 0x548C8E0, 0x14C3950: 0x14C3AB2, 0x1533E80: 0x1533FDA, 0x14C4D00: 0x14C4DD1}
SLOTS = {DRAIN_SLOT: DRAIN, PANIC_SLOT: PANIC, 0x64E7440: 0x5A6BFB0}
GLOB_DAT = {0x64DFFC0: "write", 0x64DFFC8: "__errno_location"}
# Direct-call census (every e8 rel32 in .text) and RELATIVE-slot census for the path's functions.
CALLERS = {0x5486720: [0x5A06DB6], 0x5A06600: [0x5618710], 0x56186C0: [0x4FCB795], 0x548CE30: [0x5A6C0AA],
           0x5A08720: [0x5A077E1, 0x5A6C16A]}
NO_SLOT = (0x5486720, 0x5A06600, 0x56186C0, 0x548CE30, 0x5A08720)

PINNED = [
    # 0x5a6bfb0: the 0x4e38-byte box from 0x548ce30 goes to +0x450 of the 0x470-byte value at rsp+0x1240.
    (0x5A6C0AA, "e8810da2ff", "call 0x548ce30"),
    (0x5A6C0AF, "4989c6", "mov r14, rax"),
    (0x5A6C0B2, "4c8b7828", "mov r15, [rax+0x28]"),
    (0x5A6C10A, "4c89b42490160000", "mov [rsp+0x1690], r14"),
    (0x5A6C11A, "4c89a42498160000", "mov [rsp+0x1698], r12"),
    (0x5A6C122, "4c8db42440120000", "lea r14, [rsp+0x1240]"),
    (0x5A6C132, "ba50040000", "mov edx, 0x450"),
    (0x5A6C16A, "e8b1c5f9ff", "call 0x5a08720"),
    (0x5A6C1CC, "ba70040000", "mov edx, 0x470"),
    (0x5A6C2EC, "bf380b0000", "mov edi, 0xb38"),
    # 0x4fcb590: write-locks the word at +0x6a8 of [rsi+0x20] and passes +0x6b0 in the closure's +0x20.
    (0x4FCB5A1, "4989f5", "mov r13, rsi"),
    (0x4FCB5AC, "4c8b7620", "mov r14, [rsi+0x20]"),
    (0x4FCB5B0, "410fb686200b0000", "movzx eax, byte [r14+0xb20]"),
    (0x4FCB6A4, "b908000000", "mov ecx, 8"),
    (0x4FCB6AB, "f0490fb18ea8060000", "lock cmpxchg [r14+0x6a8], rcx"),
    (0x4FCB77C, "498d86b0060000", "lea rax, [r14+0x6b0]"),
    (0x4FCB783, "4889442470", "mov [rsp+0x70], rax"),
    (0x4FCB790, "488d742450", "lea rsi, [rsp+0x50]"),
    (0x4FCB795, "e826cf6400", "call 0x56186c0"),
    # 0x56186c0: calls 0x5a06600 with RSI = the closure's +0x20.
    (0x5618704, "488b7620", "mov rsi, [rsi+0x20]"),
    (0x5618710, "e8ebde3e00", "call 0x5a06600"),
    # 0x5a06600: [rsp+0x18] = RSI + 0x450, passed as RSI to 0x5486720.
    (0x5A06614, "4989f7", "mov r15, rsi"),
    (0x5A06687, "498b8f50040000", "mov rcx, [r15+0x450]"),
    (0x5A06727, "498d8750040000", "lea rax, [r15+0x450]"),
    (0x5A0672E, "4889442418", "mov [rsp+0x18], rax"),
    (0x5A067F4, "4c89bc24e8000000", "mov [rsp+0xe8], r15"),
    (0x5A06C98, "4c8bbc24e8000000", "mov r15, [rsp+0xe8]"),
    (0x5A06DA2, "41833f02", "cmp dword [r15], 2"),
    (0x5A06DB1, "488b742418", "mov rsi, [rsp+0x18]"),
    (0x5A06DB6, "e865f9a7ff", "call 0x5486720"),
    # 0x5486720: r12 = [rsi], kept at [rsp+8], reloaded as rbp before the collector and the drain.
    (0x548673B, "4c8b26", "mov r12, [rsi]"),
    (0x5486900, "4c89642408", "mov [rsp+8], r12"),
    (0x5488D7F, "488b6c2408", "mov rbp, [rsp+8]"),
    (0x5488D8D, "4c8d6560", "lea r12, [rbp+0x60]"),
    (0x5488D91, "660f114500", "movupd [rbp], xmm0"),
    (0x5488E11, "4c8db5c0070000", "lea r14, [rbp+0x7c0]"),
    (0x5488E79, "83bd581c000001", "cmp dword [rbp+0x1c58], 1"),
    (0x5488E80, "7516", "jne 0x5488e98"),
    (0x5488E82, "488b4528", "mov rax, [rbp+0x28]"),                  # REX.W: the height is a u64
    (0x5488E86, "483985601c0000", "cmp [rbp+0x1c60], rax"),          # REX.W: 64-bit compare
    (0x5488E8D, "0f8271030000", "jb 0x5489204"),
    (0x5488E93, "0f94c0", "sete al"),
    (0x5488EAB, "ff15c72d0601", "call [0x64ebc78]"),
    # After the drain the same test and 64-bit compare gate the frozen-byte store.
    (0x5488EB1, "83bd581c000001", "cmp dword [rbp+0x1c58], 1"),
    (0x5488EB8, "751a", "jne 0x5488ed4"),
    (0x5488EBA, "488b4528", "mov rax, [rbp+0x28]"),
    (0x5488EBE, "483985601c0000", "cmp [rbp+0x1c60], rax"),
    (0x5488EC5, "0f8239030000", "jb 0x5489204"),
    (0x5488ECB, "7507", "jne 0x5488ed4"),
    (0x5488ECD, "c6057d6f070101", "mov byte [0x64ffe51], 1"),
    (0x548920B, "be3e000000", "mov esi, 0x3e"),
    (0x5489217, "ff1513650501", "call [0x64df730]"),
    # The log sink 0x150b310 reads the frozen byte when byte +0x14 of its first argument is set.
    (0x150B374, "450fb66514", "movzx r12d, byte [r13+0x14]"),
    (0x150B3EC, "4584e4", "test r12b, r12b"),
    (0x150B3F1, "0fb605594aff04", "movzx eax, byte [0x64ffe51]"),
    (0x150B3FA, "0f851b050000", "jne 0x150b91b"),
    (0x2C74447, "c60503ba880301", "mov byte [0x64ffe51], 1"),
    (0x548BFC2, "c605883e070101", "mov byte [0x64ffe51], 1"),
    # The drain's sync helpers (pinned, not interpreted here).
    (0x14C3976, "48b800000000b6010000", "movabs rax, 0x1b600000000"),
    (0x14C3994, "c644241201", "mov byte [rsp+0x12], 1"),
    (0x14C3999, "c644241401", "mov byte [rsp+0x14], 1"),
    (0x14C3A05, "bf00400000", "mov edi, 0x4000"),
    (0x1533EA8, "4c8b2511c1fa04", "mov r12, [0x64dffc0]"),
    (0x1533EAF, "488b2d12c1fa04", "mov rbp, [0x64dffc8]"),
    (0x1533EF5, "41ffd4", "call r12"),
]
GLOBAL_REFS = (0x150B3F1, 0x2C74447, 0x5488ECD, 0x548BFC2)   # each a 7-byte RIP form; disp32 at +2 or +3

BOX = HEAP_BASE + 0x10000
BOX_LEN = 0x4E38
TIME = bytes.fromhex("e10700000b000000110000c0")       # 12 bytes at box +0x60
FRAME_WORDS = 69                                         # [rsp+8] .. [rsp+0x228] at the window entry
FRAME_RSP = STACK_TOP - 0x100 - 8 * (FRAME_WORDS + 1)
FRAME_WORD = 0x5151000000000000

CONTROLS = [
    ("freeze_tag_cmp_0", {0x5488E7F: 0x00}),
    ("assert_jb_to_jbe", {0x5488E8E: 0x86}),
    ("flag_sete_to_setne", {0x5488E94: 0x95}),
    ("frozen_store_2", {0x5488ED3: 0x02}),
    ("frozen_jne_to_je", {0x5488ECB: 0x74}),
    ("drain_self_0x7c8", {0x5488E14: 0xC8}),
    ("time_source_0x68", {0x5488D90: 0x68}),
    ("assert_text_len_0x3d", {0x548920C: 0x3D}),
    ("state_from_rsp_0x10", {0x5488D83: 0x10}),
    # REX.W (0x48) cleared to a bare REX (0x40): 32-bit load and compare, same instruction lengths.
    ("height_cmp_32bit", {0x5488E82: 0x40, 0x5488E86: 0x40}),
    ("recheck_cmp_32bit", {0x5488EBA: 0x40, 0x5488EBE: 0x40}),
]
WIDTH_CONTROLS = ("height_cmp_32bit", "recheck_cmp_32bit")   # their changed rows are recorded
COLUMNS = ["scenario", "tag", "height", "freeze", "outcome", "helpers", "collector", "drain", "box0", "globals"]


class Failure(Exception):
    pass


class Reached(Exception):
    pass


class Globals(Memory):
    """Memory with the 8 .bss bytes at 0x64ffe50 writable and zeroed on reset."""

    def __init__(self, image_):
        super().__init__(image_)
        self.globals = bytearray(8)

    def reset(self, *args):
        super().reset(*args)
        self.globals[:] = bytes(8)

    def locate(self, addr, count):
        if GLOBALS <= addr and addr + count <= GLOBALS + 8:
            return self.globals, addr - GLOBALS
        return super().locate(addr, count)


class Window(Machine):
    def __init__(self, image_, patches=None):
        super().__init__(image_, patches)
        self.memory = Globals(image_)

    def step(self, row):
        if row.va == STOP:
            raise Reached()
        return super().step(row)


CACHES = {}


def raw(image_, va, count):
    at = image_.offset(va)
    return bytes(image_.blob[at:at + count])


def grid():
    rows = []
    for tag in (0, 1, 2):
        for height in (0, 1, 0x1234, MAX):
            freezes = sorted({0, MAX, height} | ({height - 1} if height else set()) |
                             ({height + 1} if height < MAX else set()))
            for freeze in freezes:
                rows.append(("t%d_h%x_f%x" % (tag, height, freeze), tag, height, freeze))
    return rows


# (height, freeze) pairs across 2^32. In the first four the low dwords order differently from the full values
# (u64 below / u32 above, u64 below / u32 equal, u64 above / u32 equal, u64 above / u32 below). The last is an
# equal pair with the high dword set. The grid above has no pair of the first kind.
STRADDLE = ((1 << 32, (1 << 32) - 1), ((1 << 32) + 5, 5), (5, (1 << 32) + 5), ((1 << 32) - 1, 1 << 32),
            ((1 << 32) + 5, (1 << 32) + 5))


def straddles():
    return [("t%d_h%x_f%x" % (tag, height, freeze), tag, height, freeze)
            for tag in (0, 1, 2) for height, freeze in STRADDLE]


def scenarios():
    return grid() + straddles()


def box_offset(value):
    return "box+%#x" % (value - BOX) if BOX <= value < BOX + BOX_LEN else "%#x" % value


def run(image_, relative, scenario, patches=None):
    name, tag, height, freeze = scenario
    m = Window(image_, patches)
    m.cache = CACHES.setdefault(tuple(sorted((patches or {}).items())), {})
    mem = m.memory
    mem.reset()
    for slot in SLOTS:
        mem.statics[slot] = relative[slot]
    box = bytearray(b"\x5b" * BOX_LEN)
    struct.pack_into("<Q", box, 0x28, height)
    struct.pack_into("<Q", box, 0x1C58, tag)
    struct.pack_into("<Q", box, 0x1C60, freeze)
    box[0x60:0x6C] = TIME
    mem.put_bytes(BOX, bytes(box))
    frame = [FRAME_WORD + index for index in range(FRAME_WORDS)]
    frame[0] = BOX
    helpers, collector, drain = [], [], []

    def helper(address):
        def hook(mm):
            helpers.append("%#x(rsp+%#x,%s,%s,%s)" % (
                address, mm.regs[RDI] - FRAME_RSP, box_offset(mm.regs[RSI]),
                mem.bytes_at(mm.regs[RDX], 12).hex(), box_offset(mm.regs[RCX])))
        return hook

    def collect(mm):
        words = struct.unpack("<QQ", mem.bytes_at(mm.regs[RSI], 16))
        collector.append("%s (%#x,%#x) %s rcx=%#x r8=%#x" % (
            box_offset(mm.regs[RDI]), words[0], words[1], box_offset(mm.regs[RDX]), mm.regs[RCX], mm.regs[R8]))

    def drain_hook(mm):
        drain.append("%s time=%s edx=%#x" % (box_offset(mm.regs[RDI]), mem.bytes_at(mm.regs[RSI], 12).hex(),
                                             mm.regs[RDX] & 0xFFFFFFFF))

    def panic(mm):
        path, line, column = image_.location(mm.regs[RDX], relative)
        raise Panicked("%s@%s:%d:%d" % (mem.bytes_at(mm.regs[RDI], mm.regs[RSI] & 0xFFFFFFFF).decode(),
                                        path, line, column))

    m.calls = {HELPERS[0]: helper(HELPERS[0]), HELPERS[1]: helper(HELPERS[1]), COLLECTOR: collect}
    m.slots = {DRAIN: drain_hook, PANIC: panic}
    try:
        m.run(WINDOW, {}, stack=tuple(frame))
        outcome = "returned"
    except Reached:
        outcome = "stop"
    except Panicked as error:
        outcome = "panic:%s" % error
    except Halt as error:
        if not patches:
            raise
        outcome = "halt:%s" % error
    return dict(scenario=name, tag=str(tag), height="%#x" % height, freeze="%#x" % freeze, outcome=outcome,
                helpers=";".join(helpers) or "-", collector=";".join(collector) or "-", drain=";".join(drain) or "-",
                box0=mem.bytes_at(BOX, 16).hex(), globals=bytes(mem.globals).hex())


def expected_row(tag, height, freeze):
    def frame_word(at):
        return FRAME_WORD + (at - 8) // 8

    flag = int(tag == 1 and freeze == height)
    row = dict(
        helpers=";".join("%#x(rsp+%#x,box+%#x,%s,box+0x4a78)" % (address, at, off, TIME.hex())
                         for address, at, off in ((HELPERS[0], 0xC0, 0x4908), (HELPERS[1], 0x110, 0x49C0))),
        collector="box+0x7c0 (0x3,%#x) box+0x90 rcx=%#x r8=%#x" % (MIN + 2, frame_word(0x1B0), frame_word(0x1A8)),
        box0=struct.pack("<QQ", frame_word(0x210), frame_word(0x218)).hex())
    if tag == 1 and freeze < height:
        row.update(outcome="panic:" + EXPECTED_PANIC, drain="-", globals="00" * 8)
    else:
        row.update(outcome="stop", drain="box+0x7c0 time=%s edx=%#x" % (TIME.hex(), flag),
                   globals="00%02x" % flag + "00" * 6)
    return row


def check_rows(rows):
    for row in rows:
        want = expected_row(int(row["tag"]), int(row["height"], 16), int(row["freeze"], 16))
        for key, value in want.items():
            if row[key] != value:
                raise Failure("%s: %s is %r, expected %r" % (row["scenario"], key, row[key], value))


def brief(row):
    edx = row["drain"].rsplit("edx=", 1)[1] if row["drain"] != "-" else "-"
    return "%s, drain edx %s, byte 0x64ffe51 %s" % (row["outcome"].split(":")[0], edx, row["globals"][2:4])


def tsv(rows):
    return "".join("\t".join(row[c] for c in COLUMNS) + "\n" for row in [dict(zip(COLUMNS, COLUMNS))] + rows)


def census(image_, relative):
    base, code = image_.text_bytes()
    wanted = set(CALLERS)
    found = {target: [] for target in wanted}
    for match in re.finditer(rb"\xe8", code):
        at = match.start()
        if at + 5 <= len(code):
            target = base + at + 5 + struct.unpack_from("<i", code, at + 1)[0]
            if target in wanted:
                found[target].append(base + at)
    for target, sites in CALLERS.items():
        if found[target] != sites:
            raise Failure("direct calls to %#x: %s" % (target, [hex(s) for s in found[target]]))
    for target in NO_SLOT:
        if any(value == target for value in relative.values()):
            raise Failure("a RELATIVE slot targets %#x" % target)


def static_checks(image_, relative):
    for start, end in FDE_ENDS.items():
        if image_.exact_fde(start) != (start, end):
            raise Failure("FDE %#x" % start)
    for slot, target in SLOTS.items():
        if relative.get(slot) != target:
            raise Failure("slot %#x" % slot)
    dynsym, dynstr = image_.named[".dynsym"], image_.named[".dynstr"]
    names = {}
    for slot, kind, _, symbol in image_.relocations():
        if kind == 6 and slot in GLOB_DAT:
            at = dynstr["offset"] + struct.unpack_from("<I", image_.blob, dynsym["offset"] + 24 * symbol)[0]
            names[slot] = bytes(image_.blob[at:image_.blob.index(b"\0", at)]).decode()
    if names != GLOB_DAT:
        raise Failure("GLOB_DAT symbols %s" % names)
    for va, hexed, text in PINNED:
        if raw(image_, va, len(hexed) // 2).hex() != hexed:
            raise Failure("pinned %#x (%s): %s" % (va, text, raw(image_, va, len(hexed) // 2).hex()))
    for va in GLOBAL_REFS:
        data = raw(image_, va, 7)
        disp_at = 3 if data[0] == 0x0F else 2
        if va + 7 + struct.unpack_from("<i", data, disp_at)[0] != GLOBALS + 1:
            raise Failure("global reference %#x" % va)
    if raw(image_, MESSAGE, MESSAGE_LEN).decode() != ASSERTION:
        raise Failure("assertion text")
    if "%s:%d:%d" % image_.location(LOCATION, relative) != EXPECTED_PANIC.split("@")[1]:
        raise Failure("assertion Location")
    census(image_, relative)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate oracle.tsv and records.json")
    args = parser.parse_args()
    image_ = load_image()
    relative = image_.relative()
    print("target", SHA256)
    static_checks(image_, relative)
    rows = [run(image_, relative, scenario) for scenario in scenarios()]
    check_rows(rows)
    text = tsv(rows)
    first = len(grid())
    controls, across, width = {}, {}, {}
    by_name = {row["scenario"]: row for row in rows}
    for name, patch in CONTROLS:
        patched = [run(image_, relative, scenario, patch) for scenario in scenarios()]
        changes = [new != row for new, row in zip(patched, rows)]
        changed = sum(changes)
        if not changed:
            raise Failure("control %s changed no row" % name)
        controls[name], across[name] = changed, sum(changes[first:])
        print("control %s: %d/%d rows changed, %d of them across 2^32" % (name, changed, len(rows), across[name]))
        if name in WIDTH_CONTROLS:
            width[name] = {new["scenario"]: brief(new) for new, change in zip(patched, changes) if change}
            for scenario, patched_brief in width[name].items():
                print("  %s: %s (unpatched: %s)" % (scenario, patched_brief, brief(by_name[scenario])))
    counts = {"rows": len(rows), "grid_rows": first, "panic": sum(r["outcome"].startswith("panic") for r in rows),
              "flag_1": sum(r["drain"].endswith("edx=0x1") for r in rows),
              "flag_0": sum(r["drain"].endswith("edx=0x0") for r in rows)}
    records = {"target_sha256": SHA256, "window": [hex(WINDOW), hex(STOP)], "counts": counts, "controls": controls,
               "controls_rows_across_2_32": across, "width_control_rows": width, "pinned": len(PINNED),
               "fdes": len(FDE_ENDS),
               "callers": {hex(k): [hex(s) for s in v] for k, v in CALLERS.items()}}
    print("rows %(rows)d (grid %(grid_rows)d): panic %(panic)d, flag 1 %(flag_1)d, flag 0 %(flag_0)d" % counts)
    if args.write:
        (HERE / "oracle.tsv").write_text(text)
        (HERE / "records.json").write_text(json.dumps(records, indent=1, sort_keys=True) + "\n")
    else:
        if (HERE / "oracle.tsv").read_text() != text:
            raise Failure("oracle.tsv differs")
        if json.loads((HERE / "records.json").read_text()) != records:
            raise Failure("records.json differs")
        print("oracle.tsv and records.json match")
    print("PASS")


if __name__ == "__main__":
    try:
        main()
    except Failure as error:
        print("FAIL", error)
        sys.exit(1)
