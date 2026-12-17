#!/usr/bin/env python3
"""RE-005 #3917: the node #115 ledger-recorder constructor 0x51cf360 interpreted on output-flag combinations.

Static only. The pinned ELF is read and interpreted by tools/x86_115.py; it is never executed. 0x51cf360 (slot
0x64e7428) runs as target bytes with RDI = a 0xb70-byte heap result and RSI = a 0x28-byte argument whose bytes are the
setter flags of RE-008-output-flags-path-115. In the serve-evm-rpc arm 0x5b57a00 also runs as target bytes. Allocation,
deallocation, memcpy, alloc::fmt::format, the two writer helpers 0x1546700 and 0x1546000, the replica-bucket lookup
0x154aa00, the panic entry and the four database helpers of that arm are stubs with the contracts stated in README.md.
Every row records the eight recorders (writer name and mode word) in slot order, the EVM and clearinghouse members, the
two optional values, the block-time word, the shift byte, rbp and rbx at 0x51d0a80, the global flush byte, the
construction order of the writer names and the frees. Byte patches of the constructor must each change the oracle.

    python3 research/work-items/RE-005-node115-bridge-request-mutation/ledger-recorder-constructor/verify.py [--write]
"""

import argparse
import itertools
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (HEAP_BASE, RAX, RBP, RBX, RDI, RDX, RSI, SHA256, Halt, Machine, Panicked,  # noqa: E402
                     decode_range, load_image)

ORACLE = HERE / "oracle.tsv"
RECORDS = HERE / "records.json"

CTOR, CTOR_END, CTOR_SLOT = 0x51CF360, 0x51D0F70, 0x64E7428
CTOR_CALLS = ((0x2AEC025, 0x2AEAEF0, 0x2AF0654), (0x2CB7645, 0x2CB6500, 0x2CBBBDF))
EVM_RPC = 0x5B57A00
SHIFT_SITE = 0x51D0A80                   # cmp rbx, rbp; setne [r15+0xb68]
MIN = 1 << 63
# RELATIVE slots the constructor reads: slot -> (target, role).
SLOTS = {
    0x64DF480: (0x6355830, "alloc"), 0x64DF4A0: (0x635DE30, "dealloc"), 0x64DF498: (0x141E264, "alloc_error"),
    0x64DF6E8: (0x141E3A0, "format"), 0x64DF6B8: (0x1680E80, "panic"), 0x64E0F98: (0x1546700, "writer_new"),
    0x64E0FA0: (0x1546000, "writer_open"), 0x64E1058: (0x154AA00, "replica_bucket"), 0x64EBC10: (0x5A8E530, "arc_slow"),
}
FLUSH_GOT, FLUSH_GLOBAL = 0x64E0F88, 0x64FFE50   # GOT slot -> the global extra-flush byte (RE-008-output-flags-115)
MEMCPY_SLOT, MEMCPY_MARK = 0x64DF508, 0x7700000508
FDE_ENDS = {CTOR: CTOR_END, 0x1546700: 0x1546A6A, 0x1546000: 0x1546373, 0x154AA00: 0x154ABE3, EVM_RPC: 0x5B57B46,
            0x141E3A0: 0x141E538, 0x5616320: 0x5616333}
# Direct calls of the serve-evm-rpc arm (0x51d04b1..0x51d04f9) and of 0x5b57a00, all stubs.
DB_CALLS = (0x57C4420, 0x4E33EF0, 0x57C5CF0, 0x57C58D0, 0x57C6110)
STR_DISPLAY = 0x5616320                  # the formatter of every format argument: (ptr, len) at [rdi], then slot
STR_DISPLAY_SLOT = 0x64DF720             # 0x64df720 (0x167fa70) is tail-called
TEMPLATES = {0x44AEC9: "_by_block", 0x4415A7: "_streaming"}
PANIC_TEXT = 0x91FD5F
PANIC_LOCATION = 0x64A3660
# Recorder slots of the result (self+0x3b0 + 0xc8*i): base name, argument byte that enables it, the drain's writer
# (ledger-recorder-drain) and the gather copy that places it (destination, source).
SLOT_BASE, SLOT_STRIDE = 0x3B0, 0xC8
RECORDER_SLOTS = (
    ("node_trades", 0x19, 0x4E3CF00, 0x51D0758),
    ("node_fills", 0x1A, 0x4E3AD40, 0x51D0770),
    ("node_raw_book_diffs", 0x1B, 0x4E3A3E0, 0x51D0788),
    ("node_twap_statuses", 0x1A, 0x4E3D0E0, 0x51D07A0),
    ("node_order_statuses", 0x1C, 0x4E398A0, 0x51D07B8),
    ("misc_events", 0x1D, 0x4E3D4A0, 0x51D07D0),
    ("hip3_oracle_updates", 0x1E, 0x4E3C3C0, 0x51D07E8),
    ("system_and_core_writer_actions", 0x1F, 0x4E39C60, 0x51D0800),
)
MISC_EVENTS_SLOT = 5                     # self+0x798, state +0xf58: the withdraw LedgerUpdate recorder
FLAG_NAMES = ("write_trades", "write_fills", "write_raw_book_diffs", "write_order_statuses", "write_misc_events",
              "write_hip3_oracle_updates", "write_system_and_core_writer_actions")

OUT = HEAP_BASE + 0x10000                # the 0xb70-byte result (RDI)
ARG = HEAP_BASE + 0x20000                # the 0x28-byte argument (RSI)
UCH_TEXT = HEAP_BASE + 0x20100           # bytes of the clearinghouse-states string
FLUSH_AT = HEAP_BASE + 0x20200           # heap mirror of the global flush byte
ARC = HEAP_BASE + 0x20300                # the Arc returned by the 0x4e33ef0 stub
ARENA = HEAP_BASE + 0x40000              # bump arena of the alloc, format and writer stubs
RESULT_LEN = 0xB70
UCH_VALUES = {"none": None, "empty": b"", "abc": b"abc"}
REPLICA_VALUES = {"none": None, "empty": b"", "bucket": b"bucket-a"}
COLUMNS = ("scenario", "writers", "mode_flags", "knobs", "outcome", "flush", "rbp", "rbx", "slots", "evm", "uch",
           "options", "tail", "order", "frees")


class Failure(Exception):
    pass


class Tracing(Machine):
    """Machine that records rbp and rbx whenever the shift comparison 0x51d0a80 executes."""

    def __init__(self, image_, patches=None):
        super().__init__(image_, patches)
        self.at_shift = []

    def step(self, row):
        if row.va == SHIFT_SITE:
            self.at_shift.append((self.regs[RBP], self.regs[RBX]))
        return super().step(row)


CACHES = {}


def raw(image_, va, count):
    return bytes(image_.blob[image_.offset(va):image_.offset(va) + count])


def template(image_, va):
    """Pieces of a Rust 1.95 format template: 0xc0 is the next argument, 1..0x7f literal bytes follow, 0 ends."""
    pieces, at = [], va
    while True:
        byte = raw(image_, at, 1)[0]
        at += 1
        if byte == 0:
            return pieces
        if byte == 0xC0:
            pieces.append(None)
        elif byte < 0x80:
            pieces.append(raw(image_, at, byte))
            at += byte
        else:
            raise Halt("unsupported template byte %#x at %#x" % (byte, at - 1))


def writer_image(index, name_ptr, name_len):
    """The 0xb0 bytes the writer_new stub returns: the name as a String, a pattern that names the call, and the two
    byte stores of 0x1546700 (+0xa8 = 0 at 0x1546969, +0xaa = 0 at 0x1546970)."""
    head = struct.pack("<QQQ", name_len, name_ptr, name_len)
    image = bytearray(head + bytes((0x60 + 7 * index + position) & 0xFF for position in range(0x18, 0xB0)))
    image[0xA8] = image[0xAA] = 0
    return bytes(image)


def knobs_text(k):
    return "buf_off=%d;evm_rpc=%d;uch=%s;b18=%d;replica=%s" % (k["buf_off"], k["evm_rpc"], k["uch"], k["b18"],
                                                               k["replica"])


def run(image_, relative, scenario, patches=None, fill=0x5C):
    """Interpret 0x51cf360 for one scenario; returns (row fields, result bytes, machine)."""
    name, writers, batch, stream, k = scenario
    m = Tracing(image_, patches)
    m.cache = CACHES.setdefault(tuple(sorted((patches or {}).items())), {})
    m.memory.reset()
    mem = m.memory
    for slot, (target, _) in SLOTS.items():
        mem.statics[slot] = relative[slot]
    mem.statics[MEMCPY_SLOT] = MEMCPY_MARK
    mem.statics[FLUSH_GOT] = FLUSH_AT
    mem.write(FLUSH_AT, 1, 0)
    mem.put_bytes(OUT, bytes((fill + 3 * position) & 0xFF for position in range(RESULT_LEN)))
    # The argument: Option<String> at +0 (None = i64::MIN), then the setter bytes +0x18..+0x23, +0x24..+0x27 = 0x77.
    uch = UCH_VALUES[k["uch"]]
    if uch is None:
        head = struct.pack("<QQQ", MIN, 0x5A5A5A5A5A5A5A5A, 0x5A5A5A5A5A5A5A5A)
    else:
        mem.put_bytes(UCH_TEXT, uch + b"\0")
        head = struct.pack("<QQQ", len(uch), UCH_TEXT if uch else 1, len(uch))
    flags = bytes([k["b18"]] + list(writers) + [k["buf_off"], batch, stream, k["evm_rpc"]]) + b"\x77" * 4
    mem.put_bytes(ARG, head + flags)
    events, order, frees, arena, writer_calls, images = [], [], [], [ARENA], [0], {}
    replica = REPLICA_VALUES[k["replica"]]

    def bump(size):
        at = arena[0]
        arena[0] += (size + 15) & ~15
        return at

    def alloc(mm):
        mm.regs[RAX] = bump(mm.regs[RDI])

    def dealloc(mm):
        pointer, size = mm.regs[RDI], mm.regs[RSI]
        text = mem.bytes_at(pointer, size) if 0 < size < 64 else b""
        frees.append("%s:%#x" % (text.decode(errors="replace") if text else "%#x" % pointer, size))

    def memcpy(mm):
        mem.copy(mm.regs[RDI], mm.regs[RSI], mm.regs[RDX])
        mm.regs[RAX] = mm.regs[RDI]

    def format_(mm):
        args, out = [], b""
        for index, piece in enumerate(template(image_, mm.regs[RSI])):
            if piece is not None:
                out += piece
                continue
            value, formatter = mem.read(mm.regs[RDX] + 16 * len(args), 8), mem.read(mm.regs[RDX] + 16 * len(args) + 8, 8)
            if formatter != STR_DISPLAY:
                raise Halt("format argument with formatter %#x" % formatter)
            out += mem.bytes_at(mem.read(value, 8), mem.read(value + 8, 8))
            args.append(value)
        at = bump(len(out))
        mem.put_bytes(at, out)
        for lane, word in enumerate((len(out), at, len(out))):
            mem.write(mm.regs[RDI] + 8 * lane, 8, word)
        events.append("format@%#x" % mm.regs[RSI])
        mm.regs[RAX] = mm.regs[RDI]

    def writer_new(mm):
        text = mem.bytes_at(mm.regs[RSI], mm.regs[RDX])
        order.append(text.decode())
        copy = bump(len(text))
        mem.put_bytes(copy, text)
        image = writer_image(writer_calls[0], copy, len(text))
        writer_calls[0] += 1
        images[copy] = image
        mem.put_bytes(mm.regs[RDI], image)
        mm.regs[RAX] = mm.regs[RDI]

    def writer_open(mm):
        # 0x1546000 stores +0xa8 = 1 in its input (0x1546046) before moving the 0xb0 bytes out (0x154625e).
        mem.write(mm.regs[RSI] + 0xA8, 1, 1)
        mem.copy(mm.regs[RDI], mm.regs[RSI], 0xB0)
        mm.regs[RAX] = mm.regs[RDI]

    def replica_bucket(mm):
        events.append("replica_lookup")
        if replica is None:
            mem.write(mm.regs[RDI], 8, MIN)
            return
        at = bump(max(len(replica), 1)) if replica else 1
        if replica:
            mem.put_bytes(at, replica)
        for lane, word in enumerate((len(replica), at, len(replica))):
            mem.write(mm.regs[RDI] + 8 * lane, 8, word)
        mm.regs[RAX] = mm.regs[RDI]

    def panic(mm):
        message, tagged = mm.regs[RDI], mm.regs[RSI] & 0xFFFFFFFF
        if not tagged & 1:
            raise Halt("panic arguments are not a static str (%#x)" % tagged)
        path, line, column = image_.location(mm.regs[RDX], relative)
        raise Panicked("%s@%s:%d:%d" % (mem.bytes_at(message, tagged >> 1).decode(), path, line, column))

    def halt(role):
        def hook(mm):
            raise Halt("stub %s reached" % role)
        return hook

    def db(address):
        def hook(mm):
            events.append("db:%#x" % address)
            if address == 0x4E33EF0:
                mem.write(ARC, 8, 2)
                mem.write(ARC + 8, 8, 1)
                mm.regs[RAX] = ARC
            elif address in (0x57C5CF0, 0x57C58D0, 0x57C6110):
                mem.put_bytes(mm.regs[RDI], struct.pack("<Q", 0x0E0E0000 + (address & 0xFFFF)) + bytes(0xF0))
                mm.regs[RAX] = mm.regs[RDI]
        return hook

    def arc_slow(mm):
        events.append("arc_drop_slow")

    hooks = {"alloc": alloc, "dealloc": dealloc, "format": format_, "panic": panic, "writer_new": writer_new,
             "writer_open": writer_open, "replica_bucket": replica_bucket, "arc_slow": arc_slow,
             "alloc_error": halt("alloc_error")}
    m.slots = {target: hooks[role] for _, (target, role) in SLOTS.items()}
    m.slots[MEMCPY_MARK] = memcpy
    m.calls = {address: db(address) for address in DB_CALLS}
    m.real = frozenset({EVM_RPC})
    outcome = "ok"
    try:
        returned = m.run(CTOR, {RDI: OUT, RSI: ARG})
        if returned != OUT:
            raise Failure("%s: returned %#x" % (name, returned))
    except Panicked as error:
        outcome = "panic:%s" % error
    result = mem.bytes_at(OUT, RESULT_LEN)
    shift = m.at_shift
    row = dict(scenario=name, writers="".join(str(bit) for bit in writers),
               mode_flags=("b" if batch else "-") + ("s" if stream else "-"), knobs=knobs_text(k), outcome=outcome,
               flush=str(mem.read(FLUSH_AT, 1)),
               rbp="%#x" % shift[0][0] if shift else "-", rbx="%#x" % shift[0][1] if shift else "-",
               order=",".join(order) or "-", frees=",".join(frees) or "-")
    if outcome == "ok":
        row.update(describe(mem, result, images))
    else:
        row.update(slots="-", evm="-", uch="-", options="-", tail="-")
    row["_events"] = events
    return row, result, m


def word(data, at):
    return struct.unpack_from("<Q", data, at)[0]


def writer_text(mem, data, at, images):
    """A writer moved into the result: its name, then (aaN) when its 0xb0 bytes are the opened stub image apart from
    byte +0xaa, whose value N is shown, or (changed) otherwise."""
    length, pointer = word(data, at + 0x10), word(data, at + 8)
    text = mem.bytes_at(pointer, length).decode() if length < 64 else "?"
    expected = images.get(pointer)
    if expected is not None:
        expected = bytearray(expected)
        expected[0xA8] = 1
    intact = expected is not None and data[at:at + 0xAA] == expected[:0xAA] and \
        data[at + 0xAB:at + 0xB0] == expected[0xAB:]
    return "%s(%s)" % (text, "aa%d" % data[at + 0xAA] if intact else "changed")


def mode_text(data, at):
    first = word(data, at)
    if first == MIN:
        return "event"
    if first == MIN + 2:
        return "block"
    if first < MIN:
        return "buf(%d,%#x,%d)" % (first, word(data, at + 8), word(data, at + 16))
    return "word=%#x" % first


def describe(mem, data, images):
    slots = []
    for index in range(len(RECORDER_SLOTS)):
        at = SLOT_BASE + SLOT_STRIDE * index
        if word(data, at) == MIN:
            slots.append("-")
        else:
            slots.append("%s/%s" % (writer_text(mem, data, at, images), mode_text(data, at + 0xB0)))
    tag = word(data, 0)
    if tag == 2:
        evm = "file:%s" % writer_text(mem, data, 8, images)
    else:
        evm = "rpc:tag=%#x;writer@+0x2e8=%s;+0xf8=%#x;+0x1f0=%#x" % (
            tag, writer_text(mem, data, 0x2E8, images), word(data, 0xF8), word(data, 0x1F0))
    at = 0x9F0
    if word(data, at) == MIN:
        uch = "-"
    else:
        length = word(data, at + 16)
        uch = "str=%r;cap=%d;writer=%s;vec=(%d,%#x,%d);w=%d;b=%d" % (
            mem.bytes_at(word(data, at + 8), length).decode() if length else "", word(data, at),
            writer_text(mem, data, at + 0x18, images), word(data, at + 0xC8), word(data, at + 0xD0),
            word(data, at + 0xD8), word(data, at + 0xE0), data[at + 0xE8])
    options = []
    for at in (0xAE0, 0xB18):
        if word(data, at) == MIN + 1:
            options.append("none")
        else:
            options.append("some(%d,%#x,%d,%d,%r,%d)" % (word(data, at), word(data, at + 8), word(data, at + 16),
                                                          word(data, at + 24),
                                                          struct.unpack_from("<d", data, at + 32)[0],
                                                          struct.unpack_from("<I", data, at + 40)[0]))
    tail = "vec398=(%d,%#x,%d);date=%d;shift=%d" % (word(data, 0x398), word(data, 0x3A0), word(data, 0x3A8),
                                                    struct.unpack_from("<I", data, 0xB58)[0], data[0xB68])
    return dict(slots=";".join(slots), evm=evm, uch=uch, options=",".join(options), tail=tail)


DEFAULT = dict(buf_off=0, evm_rpc=0, uch="none", b18=0, replica="none")
MODES = ((0, 0), (1, 0), (0, 1))


def scenarios():
    rows = []
    for bits in range(128):
        writers = tuple(bits >> (6 - index) & 1 for index in range(7))
        for batch, stream in MODES:
            rows.append(("sweep_%s_%s" % ("".join(map(str, writers)), "-b"[batch] + "-s"[stream]), writers, batch,
                         stream, DEFAULT))
    for writers in ((1,) * 7, (0,) * 7):
        for buf_off in (0, 1):
            rows.append(("conflict_%s_buf%d" % ("all" if writers[0] else "none", buf_off), writers, 1, 1,
                         dict(DEFAULT, buf_off=buf_off)))
    for buf_off, evm_rpc, uch, b18, replica in itertools.product((0, 1), (0, 1), UCH_VALUES, (0, 1), REPLICA_VALUES):
        knobs = dict(buf_off=buf_off, evm_rpc=evm_rpc, uch=uch, b18=b18, replica=replica)
        rows.append(("knobs_%s" % knobs_text(knobs).replace(";", "_"), (1,) * 7, 0, 0, knobs))
    for batch, stream in MODES[1:]:
        for writers in ((1,) * 7, (0, 0, 0, 0, 1, 0, 0)):
            knobs = dict(buf_off=1, evm_rpc=1, uch="abc", b18=1, replica="bucket")
            rows.append(("knobs_mode%s_%s" % ("-b"[batch] + "-s"[stream], "".join(map(str, writers))), writers,
                         batch, stream, knobs))
    return rows


def unwritten(image_, relative, scenario):
    """Result bytes no path wrote: unchanged under two different fills."""
    _, first, _ = run(image_, relative, scenario, fill=0x5C)
    _, second, _ = run(image_, relative, scenario, fill=0xC5)
    a = bytes((0x5C + 3 * p) & 0xFF for p in range(RESULT_LEN))
    b = bytes((0xC5 + 3 * p) & 0xFF for p in range(RESULT_LEN))
    same = [p for p in range(RESULT_LEN) if first[p] == a[p] and second[p] == b[p]]
    ranges, start = [], None
    for index, p in enumerate(same):
        if start is None:
            start = p
        if index + 1 == len(same) or same[index + 1] != p + 1:
            ranges.append("+%#x..+%#x" % (start, p + 1))
            start = None
    return ranges


def derive(image_, relative, patches=None):
    lines, rows = ["\t".join(COLUMNS)], []
    for scenario in scenarios():
        try:
            row, _, _ = run(image_, relative, scenario, patches)
        except (Halt, Failure) as error:
            row = dict(scenario=scenario[0], writers="-", mode_flags="-", knobs="-", outcome="halt:%s" % error,
                       flush="-", rbp="-", rbx="-", slots="-", evm="-", uch="-", options="-", tail="-", order="-",
                       frees="-")
        rows.append(row)
        lines.append("\t".join(row[column] for column in COLUMNS))
    return "\n".join(lines) + "\n", rows


# (name, patches): each must change the oracle.
CONTROLS = (
    ("flush_je_to_jne", {0x51CF3DE: 0x75}),                     # je 0x51cf3ea -> jne
    ("conflict_jne_to_je", {0x51CF3FC: 0x84}),                  # jne 0x51d0aba -> je
    ("stream_mode_add_to_or", {0x51CF4AC: 0x08}),               # add cl, cl -> or cl, cl
    ("trades_block_word_plus_1", {0x51CF5EA: 0x01}),            # add rax, 2 -> add rax, 1
    ("trades_buffer_pointer_0x10", {0x51CF45B: 0x10}),          # mov [rsp+0x290], 8 -> 0x10
    ("trades_template_plus_1", {0x51CF48D: 0x39}),              # lea rsi, [0x44aec9] -> [0x44aeca]
    ("misc_events_name_byte", {0x51D0139: 0x4E}),               # movabs 'misc_eve' -> 'Nisc_eve'
    ("misc_events_stream_cmp_1", {0x51CFC3C: 0x01}),            # cmp bl, 2 -> cmp bl, 1 (misc_events head)
    ("gather_raw_book_from_twap", {0x51D077F: 0x80, 0x51D0780: 0x11}),  # lea rsi, [rsp+0x1248] -> [rsp+0x1180]
    ("rbp_fills_off_min_plus_1", {0x51CF72A: 0x01}),            # movabs rbp, MIN -> MIN+1 (0x51cf728)
    ("rbp_fills_on_min_plus_1", {0x51CFDE8: 0x01}),             # movabs rbp, MIN -> MIN+1 (0x51cfde6)
    ("shift_setne_to_sete", {0x51D0A85: 0x94}),                 # setne [r15+0xb68] -> sete
    ("date_word_1", {0x51D0A7C: 0x01}),                         # mov dword [r15+0xb58], 0 -> 1
    ("option_none_rbp_plus_2", {0x51D08BF: 0x02}),              # lea rax, [rbp+1] -> [rbp+2]
)
# Instruction bytes the record relies on: (address, hex, meaning).
PINNED = (
    (0x51CF3CD, "0fb65621", "edx = argument +0x21 (batch-by-block)"),
    (0x51CF3D1, "0fb64e22", "ecx = argument +0x22 (stream-with-block-info)"),
    (0x51CF3EF, "84d20f84b5000000b30184c90f85b9160000", "dl set: bl = 1, and cl set panics at 0x51d0aba"),
    (0x51CF4AC, "00c989cb", "dl clear: bl = cl + cl (0 or 2)"),
    (0x51CF433, "84db0f8443010000", "trades: bl == 0 -> 0x51cf57e (event line, plain name)"),
    (0x51CF447, "48c78424880200000000000048c78424900200000800000048c784249802000000000000",
     "trades: bl == 1 -> mode word (0, 8, 0), a Vec"),
    (0x51CF48A, "488d3538ba27fb", "trades: bl == 1 -> template 0x44aec9 ({}_by_block)"),
    (0x51CF5DD, "48b800000000000000804883c002", "trades: bl == 2 -> mode word i64::MIN + 2"),
    (0x51CF612, "488d358e1f27fb", "trades: bl == 2 -> template 0x4415a7 ({}_streaming)"),
    (0x51CF728, "48bd0000000000000080", "fills clear: rbp = i64::MIN"),
    (0x51CFDE6, "48bd0000000000000080", "after twap: rbp = i64::MIN"),
    (0x51D08D5, "4839eb", "cmp rbx, rbp: the clearinghouse Option word against i64::MIN"),
    (0x51D098A, "488dbc24400f0000ff15c0063101", "call [slot 0x64e1058] (0x154aa00) with rdi = rsp+0xf40"),
    (0x51D0998, "488b9c24400f0000", "rbx = [rsp+0xf40], the lookup's first word"),
    (0x51D0A75, "41c787580b0000000000004839eb410f9587680b0000",
     "date word r15+0xb58 = 0; shift byte r15+0xb68 = (rbx != rbp)"),
    (STR_DISPLAY, "4889f0488b37488b57084889c7ff25ed93ec00",
     "formatter 0x5616320: rsi = [rdi], rdx = [rdi+8], rdi = the Formatter; jmp [slot 0x64df720]"),
)


def check_static(image_, relative):
    facts = {}
    for start, end in FDE_ENDS.items():
        if image_.exact_fde(start) != (start, end):
            raise Failure("FDE of %#x" % start)
    facts["fdes"] = {"%#x" % start: "%#x" % end for start, end in FDE_ENDS.items()}
    if relative.get(STR_DISPLAY_SLOT) != 0x167FA70:
        raise Failure("slot %#x" % STR_DISPLAY_SLOT)
    if relative.get(CTOR_SLOT) != CTOR:
        raise Failure("slot %#x" % CTOR_SLOT)
    for site, owner, end in CTOR_CALLS:
        if image_.exact_fde(owner) != (owner, end) or not owner <= site < end:
            raise Failure("%#x outside %#x" % (site, owner))
        if site + 6 + struct.unpack_from("<i", raw(image_, site, 6), 2)[0] != CTOR_SLOT:
            raise Failure("call at %#x does not read slot %#x" % (site, CTOR_SLOT))
    for slot, (target, role) in SLOTS.items():
        if relative.get(slot) != target:
            raise Failure("slot %#x (%s) relocates to %s" % (slot, role, relative.get(slot)))
    if relative.get(FLUSH_GOT) != FLUSH_GLOBAL or MEMCPY_SLOT in relative:
        raise Failure("flush GOT or memcpy slot")
    facts["slots"] = {"%#x" % slot: "%#x %s" % (target, role) for slot, (target, role) in SLOTS.items()}
    facts["slots"]["%#x" % FLUSH_GOT] = "%#x global flush byte" % FLUSH_GLOBAL
    for va, text, meaning in PINNED:
        if raw(image_, va, len(text) // 2).hex() != text:
            raise Failure("bytes at %#x (%s)" % (va, meaning))
    facts["pinned"] = {"%#x" % va: meaning for va, _, meaning in PINNED}
    for va, suffix in TEMPLATES.items():
        pieces = template(image_, va)
        if pieces != [None, suffix.encode()]:
            raise Failure("template %#x = %s" % (va, pieces))
    facts["templates"] = {"%#x" % va: "{}" + suffix for va, suffix in TEMPLATES.items()}
    # Every register write of rbp in the FDE; outside the landing pads only the five sites below and the epilogue pop.
    rows = decode_range(image_, CTOR, CTOR_END)
    writes = ["%#x %s" % (row.va, row.op) for row in rows
              if row.a == ("r", RBP) and row.op not in ("cmp", "test", "push")]
    expected = ["0x51cf38f movzx", "0x51cf728 mov", "0x51cf8bb mov", "0x51cfd44 mov", "0x51cfde6 mov",
                "0x51d0ab8 pop", "0x51d0c7c lea", "0x51d0e4a lea"]
    if writes != expected:
        raise Failure("rbp writers %s" % writes)
    facts["rbp_writers"] = writes
    text = raw(image_, PANIC_TEXT, 57).decode()
    if text != "cannot set both batch_by_block and stream_with_block_info":
        raise Failure("panic text")
    facts["panic"] = {"text": "%#x" % PANIC_TEXT, "location": "%#x %s:%d:%d" % (
        (PANIC_LOCATION,) + image_.location(PANIC_LOCATION, relative))}
    for name, patches in CONTROLS:
        for va in patches:
            if not CTOR <= va < CTOR_END:
                raise Failure("control %s outside 0x51cf360" % name)
    return facts


def expected_slots(row):
    """The reading under test: each slot's directory and mode word from its enabling byte and the two mode flags."""
    batch, stream = row["mode_flags"][0] == "b", row["mode_flags"][1] == "s"
    suffix, mode = ("_by_block", "buf(0,0x8,0)") if batch else ("_streaming", "block") if stream else ("", "event")
    return ";".join("%s%s(aa1)/%s" % (base, suffix, mode) if row["writers"][byte - 0x19] == "1" else "-"
                    for base, byte, _, _ in RECORDER_SLOTS)


def check_rows(by):
    """Cross-row facts the README states; each failure names the first offending row."""
    for name, row in by.items():
        conflict = row["mode_flags"] == "bs"
        if conflict != row["outcome"].startswith("panic:"):
            raise Failure("%s: outcome %s" % (name, row["outcome"]))
        knobs = dict(part.split("=") for part in row["knobs"].split(";"))
        if row["flush"] != knobs["buf_off"]:
            raise Failure("%s: flush %s" % (name, row["flush"]))
        if conflict:
            if row["outcome"] != "panic:cannot set both batch_by_block and stream_with_block_info@node/src/aux.rs:262:13" \
                    or row["order"] != "-" or row["rbp"] != "-":
                raise Failure("%s: conflict row %s" % (name, row))
            continue
        if row["rbp"] != "%#x" % MIN:
            raise Failure("%s: rbp at 0x51d0a80 = %s" % (name, row["rbp"]))
        if row["slots"] != expected_slots(row):
            raise Failure("%s: slots %s" % (name, row["slots"]))
        shift = "0" if knobs["replica"] == "none" else "1"
        if not row["tail"].endswith(";date=0;shift=" + shift) or not row["tail"].startswith("vec398=(0,0x8,0)"):
            raise Failure("%s: tail %s" % (name, row["tail"]))
        if row["rbx"] != ("%#x" % MIN if knobs["replica"] == "none" else "%#x" % len(REPLICA_VALUES[knobs["replica"]])):
            raise Failure("%s: rbx %s" % (name, row["rbx"]))
        options = "none,none" if knobs["b18"] == "0" else ",".join(["some(0,0x8,0,0,15.0,0)"] * 2)
        if row["options"] != options:
            raise Failure("%s: options %s" % (name, row["options"]))
        if (row["uch"] == "-") != (knobs["uch"] == "none"):
            raise Failure("%s: uch %s" % (name, row["uch"]))
        evm_file = row["evm"] == "file:evm_block_and_receipts(aa1)"
        if evm_file != (knobs["evm_rpc"] == "0") or not (evm_file or "writer@+0x2e8=evm_block_and_receipts(aa1)" in
                                                          row["evm"]):
            raise Failure("%s: evm %s" % (name, row["evm"]))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image_ = load_image()
    relative = image_.relative()
    try:
        facts = check_static(image_, relative)
        text, rows = derive(image_, relative)
        by = {row["scenario"]: row for row in rows}
        halted = [name for name, row in by.items() if row["outcome"].startswith("halt")]
        if halted:
            raise Failure("baseline halted: %s (%s)" % (halted[:3], by[halted[0]]["outcome"]))
        check_rows(by)
        layout = {}
        for label, scenario in (("all_by_block_uch_b18_replica", ("layout", (1,) * 7, 1, 0, dict(
                buf_off=0, evm_rpc=0, uch="abc", b18=1, replica="bucket"))),
                                ("none_default", ("layout", (0,) * 7, 0, 0, DEFAULT)),
                                ("all_event_evm_rpc", ("layout", (1,) * 7, 0, 0, dict(DEFAULT, evm_rpc=1)))):
            layout[label] = unwritten(image_, relative, scenario)
        controls = []
        for name, patches in CONTROLS:
            changed, _ = derive(image_, relative, patches)
            count = sum(1 for a, b in zip(text.splitlines(), changed.splitlines()) if a != b)
            controls.append((name, patches, count))
            print("control %-28s %s: %d rows changed" % (
                name, {"%#x" % va: "%#04x->%#04x" % (raw(image_, va, 1)[0], value) for va, value in patches.items()},
                count))
        missed = [name for name, _, count in controls if count == 0]
        if missed:
            raise Failure("byte controls not detected: %s" % missed)
        records = dict(
            target=SHA256, function="%#x..%#x" % (CTOR, CTOR_END), static=facts,
            scenarios=len(rows), rows_reaching_0x51d0a80=sum(1 for row in rows if row["rbp"] != "-"),
            rbp_at_0x51d0a80=sorted({row["rbp"] for row in rows if row["rbp"] != "-"}),
            recorder_slots=[dict(offset="%#x" % (SLOT_BASE + SLOT_STRIDE * index), base=base,
                                 enabled_by="argument +%#x (%s)" % (byte, FLAG_NAMES[byte - 0x19]),
                                 drain_writer="%#x" % writer, gather_copy="%#x" % copy)
                            for index, (base, byte, writer, copy) in enumerate(RECORDER_SLOTS)],
            modes={"neither": "plain name, mode word 0x8000000000000000 (event line)",
                   "batch_by_block": "{}_by_block, mode word (0, 8, 0) (buffer)",
                   "stream_with_block_info": "{}_streaming, mode word 0x8000000000000002 (block line)",
                   "both": "panic before any writer, after the flush byte"},
            unwritten_result_bytes=layout,
            controls={name: count for name, _, count in controls})
        records_text = json.dumps(records, indent=1, sort_keys=True) + "\n"
        print("target", SHA256)
        print("rows", len(rows), "rbp at 0x51d0a80", records["rbp_at_0x51d0a80"], "in",
              records["rows_reaching_0x51d0a80"], "rows")
        for name in ("sweep_1111111_--", "sweep_1111111_b-", "sweep_1111111_-s", "sweep_0000100_--",
                     "conflict_all_buf1", "knobs_buf_off=1_evm_rpc=1_uch=abc_b18=1_replica=bucket"):
            row = by[name]
            print("%-30s %s flush=%s rbp=%s rbx=%s\n    slots=%s\n    evm=%s uch=%s\n    options=%s tail=%s\n"
                  "    order=%s\n    frees=%s" % (name, row["outcome"], row["flush"], row["rbp"], row["rbx"],
                                                  row["slots"], row["evm"], row["uch"], row["options"], row["tail"],
                                                  row["order"], row["frees"]))
        for label, ranges in layout.items():
            print("unwritten %s: %s" % (label, ", ".join(ranges)))
        print("scenarios %d, controls detected %d/%d" % (len(rows), len(controls) - len(missed), len(controls)))
        if args.write:
            ORACLE.write_text(text)
            RECORDS.write_text(records_text)
            print("wrote", ORACLE.name, RECORDS.name)
        else:
            if ORACLE.read_text() != text:
                raise Failure("oracle.tsv differs from the derivation")
            if RECORDS.read_text() != records_text:
                raise Failure("records.json differs from the derivation")
            print("oracle.tsv matches")
    except (Failure, Halt) as error:
        print("FAIL", error)
        return 1
    print("PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
