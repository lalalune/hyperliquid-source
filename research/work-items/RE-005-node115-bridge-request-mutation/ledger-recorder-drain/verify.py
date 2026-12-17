#!/usr/bin/env python3
"""RE-005 #3917: the node #115 end-of-block drain 0x51fd0d0 of the ledger recorders, interpreted on buffered records.

Static only. The pinned ELF is read and interpreted by tools/x86_115.py; it is never executed. The harness, constants
and local shld decode come from ../ledger-recorder-emulation/verify.py. Each scenario first runs the collector
0x51fb310 (and its recorder 0x51ca4e0) in buffer mode on the seven 0x54f2840 decision rows of
../finalized-withdrawal-emulation/oracle.tsv, so the buffer at state +0x1008 holds the records the collector built.
It then runs 0x51fd0d0 (slot 0x64ebc78) on the same memory with RDI = state +0x7c0, RSI = an unmapped address and
EDX = the flag. The drain, the record drop 0x5b1be90 with its delta drop 0x5b1c630 and the chrono helpers run as
target bytes. The wall clock, the eight line writers, Vec growth, dealloc, memcpy, the three sync helpers and the
element drops of the other recorders are recording stubs. Byte patches of the drain must each change the oracle.

The static part pins the call site in 0x5486720, the block-field stores of 0x5483f50, the drained-line serializer
keys and the eight variant names of the record's `inner` enum (serializer 0x51cbc40).

    python3 research/work-items/RE-005-node115-bridge-request-mutation/ledger-recorder-drain/verify.py [--write]
"""

import argparse
import importlib.util
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402
from x86_115 import HEAP_BASE, R8, RAX, RCX, RDI, RDX, RSI, SHA256, Halt, Machine, decode_range, load_image  # noqa: E402

SPEC = importlib.util.spec_from_file_location("recorder_harness", HERE.parent / "ledger-recorder-emulation" / "verify.py")
rv = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rv)

ORACLE = HERE / "oracle.tsv"
RECORDS = HERE / "records.json"

DRAIN, CALLER, SETTER, DRAIN_SLOT = 0x51FD0D0, 0x5486720, 0x5483F50, 0x64EBC78
ELEMENT_DROP, ELEMENT_DELTA_DROP = 0x5B1BE90, 0x5B1C630
EVENTS_WRITER, EVENTS_LINE, EVENTS_SER = 0x4E3D4A0, 0x50E91B0, 0x51CD590
INNER_SER, INNER_TABLE, INNER_NICHE = 0x51CBC40, 0x91DD4C, 0x51CBC4E
SYNC_GET, SYNC_OPEN, SYNC_DROP = 0x14C3950, 0x1533E80, 0x14C4D00
OTHER_DROPS = (0x5B1E430, 0x5B1EB10, 0x5B1D0F0)
# The constructor that writes the drain's self layout, reached only through slot 0x64e7428.
CTOR, CTOR_SLOT = 0x51CF360, 0x64E7428
CTOR_CALLS = ((0x2AEC025, 0x2AEAEF0), (0x2CB7645, 0x2CB6500))
FDE_ENDS = {DRAIN: 0x51FE96D, CALLER: 0x54897E0, SETTER: 0x5484663, ELEMENT_DROP: 0x5B1BFB8,
            ELEMENT_DELTA_DROP: 0x5B1C79B, EVENTS_WRITER: 0x4E3D67D, EVENTS_LINE: 0x50E9334, EVENTS_SER: 0x51CD6DC,
            INNER_SER: 0x51CCB5E, CTOR: 0x51D0F70, 0x2AEAEF0: 0x2AF0654, 0x2CB6500: 0x2CBBBDF}
# The eight line writers the drain calls, in instruction order, with the recorder offset (from self) each receives.
WRITERS = ((0x3B0, 0x4E3CF00), (0x478, 0x4E3AD40), (0x540, 0x4E3A3E0), (0x608, 0x4E3D0E0), (0x6D0, 0x4E398A0),
           (0x798, EVENTS_WRITER), (0x860, 0x4E3C3C0), (0x928, 0x4E39C60))
OURS = 0x798
REAL = frozenset({rv.RECORDER, rv.SECONDS, rv.TIME_ADD, rv.DATE_ADD, ELEMENT_DROP, ELEMENT_DELTA_DROP})
MIN = rv.MIN
SELF, STATE = rv.SELF, rv.STATE
UNMAPPED = 0x10                         # RSI of the drain: any dereference halts
USERS = HEAP_BASE + 0x200000            # users vector of decision row i at USERS + 0x40 * i
ARENA = HEAP_BASE + 0x300000            # bump allocator of the grow stub
LAYOUT_BUFFERS = HEAP_BASE + 0x380000   # cap-1 buffers of the layout scenario
TAIL_WRITER, TAIL_ENUM = 0x9F0, 0x0     # self +0x9f0 (Option word) and self +0 (enum tag) read after the eight
CLOCK_A, CLOCK_B = rv.CLOCK_A, rv.CLOCK_B
CLOCK_MIDNIGHT, CLOCK_NEAR_MAX = rv.CLOCK_MIDNIGHT, rv.CLOCK_NEAR_MAX

# (name, ours: (writer word, mode), block time, shift, flag, drain clock, others buffered, sync handles)
# mode: "buffer" (filled by the collector), "empty" (cap 0, pointer 8), "event_line" or "block_line".
SCENARIOS = (
    ("drained", (0x30, "buffer"), rv.BLOCK_TIME, 0, 0, CLOCK_B, False, False),
    ("drained_shift", (0x30, "buffer"), rv.BLOCK_TIME, 1, 0, CLOCK_B, False, False),
    ("drained_shift_midnight", (0x30, "buffer"), rv.BLOCK_TIME, 1, 0, CLOCK_MIDNIGHT, False, False),
    ("drained_shift_max", (0x30, "buffer"), rv.BLOCK_TIME, 1, 0, CLOCK_NEAR_MAX, False, False),
    ("drained_flag", (0x30, "buffer"), rv.BLOCK_TIME, 0, 1, CLOCK_B, False, False),
    ("drained_flag_sync", (0x30, "buffer"), rv.BLOCK_TIME, 0, 1, CLOCK_B, False, True),
    ("no_block_time", (0x30, "buffer"), rv.NO_BLOCK_TIME, 1, 1, CLOCK_B, False, True),
    ("recorder_none", (MIN, "buffer"), rv.BLOCK_TIME, 0, 0, CLOCK_B, False, False),
    ("event_line_mode", (0x30, "event_line"), rv.BLOCK_TIME, 0, 0, CLOCK_B, False, False),
    ("block_line_mode", (0x30, "block_line"), rv.BLOCK_TIME, 0, 0, CLOCK_B, False, False),
    ("empty_buffer", (0x30, "empty"), rv.BLOCK_TIME, 0, 0, CLOCK_B, False, False),
    ("all_buffered", (0x30, "empty"), rv.BLOCK_TIME, 0, 0, CLOCK_B, True, False),
)
COLUMNS = ("scenario", "recorder", "mode", "block_time", "shift", "flag", "clock", "fill", "now_calls", "writers",
           "line", "after", "drops", "releases", "syncs")

# (name, patches): each must change the oracle.
CONTROLS = (
    ("block_time_test_from_0xb5c", {0x51FD0E3: 0x5C}),          # cmp dword [rdi+0xb58], 0 -> [rdi+0xb5c]
    ("ours_writer_word_from_0x7a0", {0x51FDEA3: 0xA0}),         # cmp [rbx+0x798], r15 -> [rbx+0x7a0]
    ("ours_mode_js_to_jns", {0x51FDEB6: 0x89}),                 # js 0x51fe0e8 -> jns
    ("ours_take_pointer_0x10", {0x51FDEED: 0x10}),              # mov qword [rbx+0x850], 8 -> 0x10
    ("ours_shift_je_to_jne", {0x51FDF0B: 0x85}),                # je 0x51fe011 -> jne
    ("ours_receiver_0x7a0", {0x51FE045: 0xA0}),                 # lea rdi, [rbx+0x798] -> [rbx+0x7a0]
    ("ours_block_number_over_local_time", {0x51FE08A: 0x30}),   # mov [rsp+0x28], r13 -> [rsp+0x30]
    ("ours_drop_stride_0xf0", {0x51FE0B9: 0xF0}),               # lea r14, [rdi+0xf8] -> [rdi+0xf0]
    ("ours_dealloc_size_0xf0", {0x51FE0DC: 0xF0}),              # imul rsi, rax, 0xf8 -> 0xf0
)
# Instruction bytes the record relies on: (address, hex, meaning).
PINNED = (
    (0x5488E11, "4c8db5c0070000", "lea r14, [rbp+0x7c0] (the drain's RDI)"),
    (0x5488E9D, "4c8dac2420020000", "lea r13, [rsp+0x220] (12 time bytes copied from [r12])"),
    (0x5488EA5, "4c89f7", "mov rdi, r14"),
    (0x5488EA8, "4c89ee", "mov rsi, r13"),
    (0x5488EAB, "ff15c72d0601", "call [slot 0x64ebc78]"),
    (0x5488E79, "83bd581c0000017516488b4528483985601c00000f82710300000f94c0eb0231c00fb6d0",
     "edx = [rbp+0x1c58] == 1 && [rbp+0x1c60] == [rbp+0x28]; below branches to 0x5489204"),
    (0x5483FD3, "498b752848ffc648c7c2ffffffff480f45d649895528",
     "rdx = [r13+0x28] + 1, u64::MAX on wrap; stored back to +0x28"),
    (0x5484024, "49899510130000", "mov [r13+0x1310], rdx (block_number)"),
    (0x548402B, "418b490841898d20130000498b0949898d18130000",
     "block_time: [r9+8] -> [r13+0x1320], [r9] -> [r13+0x1318]"),
    (INNER_NICHE, "488b0748b900000000000000804831c14885c0b803000000480f48c1",
     "inner index: 3 for a non-negative first word, else word ^ 2^63"),
    (0x51C15CB, "4883fa06771a", "record drop 0x51c15a0: cmp rdx, 6; ja default (index 7)"),
    (0x51D0998, "488b9c24400f0000", "constructor 0x51cf360: rbx = [rsp+0xf40]"),
    (0x51D09A0, "498dbfb0030000488db42420060000ba40060000",
     "constructor: copy 0x640 bytes (8 recorders of 0xc8) from rsp+0x620 to r15+0x3b0"),
    (0x51D0A61, "498dbff0090000488d742440baf0000000", "constructor: copy 0xf0 bytes from rsp+0x40 to r15+0x9f0"),
    (0x51D0A75, "41c787580b0000000000004839eb410f9587680b0000",
     "constructor: block_time date word r15+0xb58 = 0; shift byte r15+0xb68 = (rbx != rbp)"),
    (0x2AEC013, "4c8db3300b0000488db424e00300004c89f7ff15fdb39f03",
     "0x2aeaef0: call [slot 0x64e7428] with rdi = rbx+0xb30, rsi = rsp+0x3e0"),
    (0x2CB7633, "4c8db3300b0000488db424300700004c89f7ff15ddfd8203",
     "0x2cb6500: call [slot 0x64e7428] with rdi = rbx+0xb30, rsi = rsp+0x730"),
)
# rel32 calls of 0x5486720 (site, target): end_block twice, 0x5589950, then the collector 0x51fa7a0.
CALLER_CALLS = ((0x5486D62, 0x5601E50), (0x548726D, 0x5601E50), (0x5487E3D, 0x5589950), (0x5488E5C, 0x51FA7A0))
SWEEP = HERE.parent / "ledger-recorder-emulation" / "clock_sweep.tsv"
RECORDER_ORACLE = HERE.parent / "ledger-recorder-emulation" / "oracle.tsv"
INNER_NAMES = ("CDeposit", "Delegation", "CWithdrawal", "LedgerUpdate", "ValidatorRewards", "Funding",
               "GossipPriorityAuctionRestart", "CreateSubAccount")


class Failure(Exception):
    pass


class CountingMachine(Machine):
    """Machine that counts how often the record drop 0x5b1be90 is entered."""

    def __init__(self, image_, patches=None):
        super().__init__(image_, patches)
        self.drop_entries = 0

    def step(self, row):
        if row.va == ELEMENT_DROP:
            self.drop_entries += 1
        return super().step(row)


def lanes(mem, at):
    """The record lanes at `at` (users bytes, length, capacity, delta prefix, hash, time)."""
    cap, pointer, length = (mem.read(at + 8 * index, 8) for index in range(3))
    users = mem.bytes_at(pointer, 20 * length).hex() if length < 16 else "?"
    return "users=%s;len=%d;cap=%d;delta=%s;hash=%s;time=%s" % (
        users, length, cap, mem.bytes_at(at + 0x18, 32).hex(), mem.bytes_at(at + 0xC8, 32).hex(),
        mem.bytes_at(at + 0xE8, 12).hex())


def run(image_, relative, sources, scenario, patches=None):
    name, (word0, mode), since, shift, flag, clock, others, sync = scenario
    m = CountingMachine(image_, patches)
    m.memory.reset()
    mem = m.memory
    for slot in rv.RELATIVE_SLOTS:
        mem.statics[slot] = relative[slot]
    mem.statics[rv.MEMCPY_SLOT] = rv.MEMCPY_MARK
    # The 0xb70-byte member at self: filler, every recorder None in event-line mode, the tail words None/3.
    mem.put_bytes(SELF, bytes((0x40 + 3 * index) & 0xFF for index in range(0xB70)))
    for offset, _ in WRITERS:
        mem.write(SELF + offset, 8, MIN)
        mem.write(SELF + offset + 0x48, 8, 0x5A5A5A5A5A5A5A5A if sync else MIN)
        mem.write(SELF + offset + 0xB0, 8, MIN)
    mem.write(SELF + TAIL_WRITER, 8, MIN)
    mem.write(SELF + TAIL_ENUM, 8, 3)
    mem.write(rv.BLOCK_NUMBER_AT, 8, rv.BLOCK_NUMBER)
    mem.put_bytes(rv.BLOCK_TIME_AT, since)
    mem.write(rv.SHIFT_AT, 1, shift)
    if others:
        for index, (offset, _) in enumerate(WRITERS):
            if offset != OURS:
                mem.write(SELF + offset, 8, 0x30)
                for lane, value in enumerate((1, LAYOUT_BUFFERS + 0x1000 * index, 0)):
                    mem.write(SELF + offset + 0xB0 + 8 * lane, 8, value)
    events, reads, arena, phase = [], [], [ARENA], ["fill"]
    labels = {LAYOUT_BUFFERS + 0x1000 * index: "vec+%#x" % offset for index, (offset, _) in enumerate(WRITERS)}
    for index in range(len(sources)):
        labels[USERS + 0x40 * index] = "users#%d" % index
    buffer = {}

    def now(mm):
        # The collector reads CLOCK_A while filling; every drain read returns the scenario clock.
        mem.put_bytes(mm.regs[RDI], CLOCK_A if phase[0] == "fill" else clock)
        reads.append(phase[0])

    def memcpy(mm):
        mem.copy(mm.regs[RDI], mm.regs[RSI], mm.regs[RDX])
        mm.regs[RAX] = mm.regs[RDI]

    def dealloc(mm):
        label = labels.get(mm.regs[RDI], "buffer" if mm.regs[RDI] == buffer.get("at") else "%#x" % mm.regs[RDI])
        events.append("dealloc:%s:%#x:%d" % (label, mm.regs[RSI], mm.regs[RDX]))

    def grow(mm):
        if mm.regs[RDI] != rv.MODE_AT:
            raise Failure("%s: grow of %#x" % (name, mm.regs[RDI]))
        old_cap, old_ptr, old_len = (mem.read(rv.MODE_AT + 8 * index, 8) for index in range(3))
        new_cap = max(2 * old_cap, old_cap + 1, 4)      # stub contract: std RawVec amortized growth
        at = arena[0]
        arena[0] += rv.RECORD * new_cap
        if old_len:
            mem.copy(at, old_ptr, rv.RECORD * old_len)
        mem.write(rv.MODE_AT, 8, new_cap)
        mem.write(rv.MODE_AT + 8, 8, at)
        buffer["at"] = at

    def writer(address):
        def hook(mm):
            offset = mm.regs[RDI] - SELF
            line = mm.regs[RDX]
            stamp = mem.bytes_at(mm.regs[RSI], 12)
            cap, pointer, length = (mem.read(line + 8 * index, 8) for index in range(3))
            text = "local_time=%s;block_number=%s;block_time=%s;events=%d;cap=%d" % (
                stamp.hex(), mem.bytes_at(line + 0x18, 8).hex(), mem.bytes_at(line + 0x2C, 12).hex(), length, cap)
            if mem.bytes_at(line + 0x20, 12) != stamp:
                text += ";line_local_time=%s" % mem.bytes_at(line + 0x20, 12).hex()
            if address == EVENTS_WRITER and length <= 16:
                text += "".join("|" + lanes(mem, pointer + rv.RECORD * index) for index in range(length))
            events.append(("writer", "%#x@+%#x" % (address, offset), text))
        return hook

    def sync_get(mm):
        events.append("sync_get:+%#x" % (mm.regs[RDI] - SELF))
        mm.regs[RAX] = 0x7000 + mm.regs[RDI] - SELF

    def sync_open(mm):
        mm.regs[RAX] = mm.regs[RDI]

    def sync_drop(mm):
        events.append("sync_drop:%#x" % mem.read(mm.regs[RDI], 8))

    def other_drop(address):
        def hook(mm):
            events.append("drop:%#x" % address)
        return hook

    m.real = REAL
    m.calls = {address: writer(address) for _, address in WRITERS}
    m.calls.update({SYNC_GET: sync_get, SYNC_OPEN: sync_open, SYNC_DROP: sync_drop})
    m.calls.update({address: other_drop(address) for address in OTHER_DROPS})
    m.slots = {relative[rv.NOW_SLOT]: now, relative[rv.GROW_SLOT]: grow, relative[rv.DEALLOC_SLOT]: dealloc,
               rv.MEMCPY_MARK: memcpy}
    # Ours: the collector fills the buffer (it must run in buffer mode), or the mode is set directly.
    mem.write(rv.RECORDER_AT, 8, word0)
    fill = 0
    if mode in ("buffer", "empty"):
        for lane, value in enumerate((0, rv.DANGLING, 0)):
            mem.write(rv.MODE_AT + 8 * lane, 8, value)
    else:
        mem.write(rv.MODE_AT, 8, MIN if mode == "event_line" else MIN + 2)
    if mode == "buffer":
        mem.write(rv.RECORDER_AT, 8, 0x30)
        for index, source in enumerate(sources):
            users = USERS + 0x40 * index
            mem.put_bytes(users, bytes.fromhex(source["users"]))
            mem.write(rv.USERS_HDR, 8, int(source["cap"]))
            mem.write(rv.USERS_HDR + 8, 8, users)
            mem.write(rv.USERS_HDR + 16, 8, int(source["len"]))
            mem.put_bytes(rv.TIME_IN, bytes.fromhex(source["time"]))
            mem.put_bytes(rv.HASH_IN, bytes.fromhex(source["hash"]))
            mem.put_bytes(rv.DELTA_IN, bytes.fromhex(source["delta"]))
            m.run(rv.COLLECTOR, {RDI: SELF, RSI: rv.USERS_HDR, RDX: rv.TIME_IN, RCX: rv.HASH_IN, R8: rv.DELTA_IN})
            fill += 1
        if events or mem.read(rv.MODE_AT + 16, 8) != len(sources):
            raise Failure("%s: the collector did not buffer every record: %s" % (name, events))
        mem.write(rv.RECORDER_AT, 8, word0)
    before_reads = len(reads)
    phase[0] = "drain"
    m.drop_entries = 0
    m.run(DRAIN, {RDI: SELF, RSI: UNMAPPED, RDX: flag})
    cap, pointer, length = (mem.read(rv.MODE_AT + 8 * index, 8) for index in range(3))
    kind = "dangling" if pointer == rv.DANGLING else "buffer" if pointer == buffer.get("at") else "%#x" % pointer
    writers = [event for event in events if isinstance(event, tuple)]
    ours = [event[2] for event in writers if event[1] == "%#x@+%#x" % (EVENTS_WRITER, OURS)]
    plain = [event for event in events if not isinstance(event, tuple)]
    return dict(fill=str(fill), now_calls=str(len(reads) - before_reads),
                writers=",".join(event[1] for event in writers) or "none",
                line=ours[0] if ours else "-",
                others=";".join("%s=%s" % event[1:] for event in writers if event[1] != "%#x@+%#x" % (EVENTS_WRITER, OURS)),
                after="mode=%#x" % cap if cap >> 63 else "cap=%d;len=%d;ptr=%s" % (cap, length, kind),
                drops="record_drop_calls=%d;other=%s" % (
                    m.drop_entries, ";".join(e for e in plain if e.startswith("drop:")) or "none"),
                releases=";".join(e for e in plain if e.startswith("dealloc")) or "none",
                syncs=";".join(e for e in plain if e.startswith("sync")) or "none")


def derive(image_, relative, patches=None):
    sources = rv.delta_rows()
    lines, rows = ["\t".join(COLUMNS)], []
    for scenario in SCENARIOS:
        name, (word0, mode), since, shift, flag, clock, others, sync = scenario
        try:
            result = run(image_, relative, sources, scenario, patches)
        except Halt as error:
            result = dict(fill="-", now_calls="-", writers="halt", line=str(error), others="", after="-", drops="-",
                          releases="-", syncs="-")
        row = dict(scenario=name, recorder="%#x" % word0, mode=mode, block_time=since.hex(), shift=str(shift),
                   flag=str(flag), clock=clock.hex(), **result)
        rows.append(row)
        lines.append("\t".join(row[column] for column in COLUMNS))
    return "\n".join(lines) + "\n", rows


def raw(image_, va, count):
    return bytes(image_.blob[image_.offset(va):image_.offset(va) + count])


def inner_names(image_):
    """Variant name and field keys of each entry of the 8-entry jump table of 0x51cbc40."""
    rows = decode_range(image_, INNER_SER, FDE_ENDS[INNER_SER])
    index_of = {row.va: index for index, row in enumerate(rows)}
    names = []
    for entry in range(len(INNER_NAMES)):
        target = INNER_TABLE + struct.unpack_from("<i", image_.blob, image_.offset(INNER_TABLE) + 4 * entry)[0]
        if target not in index_of:
            raise Failure("inner table entry %d -> %#x is not an instruction of %#x" % (entry, target, INNER_SER))
        keys = []
        for position in range(index_of[target], len(rows) - 1):
            row = rows[position]
            if row.op == "jmpi" or (row.va != target and row.va in {INNER_TABLE + struct.unpack_from(
                    "<i", image_.blob, image_.offset(INNER_TABLE) + 4 * other)[0] for other in range(8)}):
                break
            if row.op == "lea" and row.a == ("r", RSI) and row.b[1] is None:
                length = [r.b[1] for r in rows[position + 1:position + 4]
                          if r.op == "mov" and r.a == ("r", RDX) and r.b[0] == "i"]
                if length:
                    keys.append(raw(image_, row.b[4], length[0]).decode())
            if len(keys) == 4:
                break
        names.append(keys)
    found = [keys[0] if keys else "?" for keys in names]
    if tuple(found) != INNER_NAMES:
        raise Failure("inner variant names %s" % found)
    return {"%d" % index: keys for index, keys in enumerate(names)}


def check_static(image_, relative):
    facts = {}
    for start, end in FDE_ENDS.items():
        if image_.exact_fde(start) != (start, end):
            raise Failure("FDE of %#x" % start)
    if relative.get(DRAIN_SLOT) != DRAIN:
        raise Failure("slot %#x relocates to %s" % (DRAIN_SLOT, relative.get(DRAIN_SLOT)))
    if not CALLER <= 0x5488EAB < FDE_ENDS[CALLER] or not SETTER <= 0x5484024 < FDE_ENDS[SETTER]:
        raise Failure("pinned sites outside their FDEs")
    for va, text, meaning in PINNED:
        if raw(image_, va, len(text) // 2).hex() != text:
            raise Failure("bytes at %#x (%s)" % (va, meaning))
    if 0x5488EAB + 6 + struct.unpack_from("<i", image_.blob, image_.offset(0x5488EAB) + 2)[0] != DRAIN_SLOT:
        raise Failure("call at 0x5488eab does not read slot %#x" % DRAIN_SLOT)
    if relative.get(CTOR_SLOT) != CTOR:
        raise Failure("slot %#x relocates to %s" % (CTOR_SLOT, relative.get(CTOR_SLOT)))
    for site, owner in CTOR_CALLS:
        if not owner <= site < FDE_ENDS[owner]:
            raise Failure("%#x outside %#x" % (site, owner))
        if site + 6 + struct.unpack_from("<i", image_.blob, image_.offset(site) + 2)[0] != CTOR_SLOT:
            raise Failure("call at %#x does not read slot %#x" % (site, CTOR_SLOT))
    facts["constructor"] = {"function": "%#x" % CTOR, "slot": "%#x" % CTOR_SLOT,
                            "calls": ["%#x in %#x" % pair for pair in CTOR_CALLS]}
    facts["pinned"] = {"%#x" % va: meaning for va, _, meaning in PINNED}
    for site, target in CALLER_CALLS:
        data = raw(image_, site, 5)
        if data[0] != 0xE8 or site + 5 + struct.unpack_from("<i", data, 1)[0] != target:
            raise Failure("%#x is not a call to %#x" % (site, target))
    facts["caller_calls"] = ["%#x->%#x" % pair for pair in CALLER_CALLS + ((0x5488EAB, DRAIN),)]
    # The drained line: events (+0), block_number (+0x18), local_time (+0x20), block_time (+0x2c).
    saved = rv.SERIALIZERS
    rv.SERIALIZERS = ((EVENTS_WRITER, EVENTS_LINE, EVENTS_SER,
                       ((0x91FCA4, b"local_time", 0x20), (0x91FAEB, b"block_time", 0x2C),
                        (0x91FCAE, b"block_number", 0x18), (0x91FCBA, b"events", 0))),)
    try:
        facts["keys"] = rv.check_keys(image_)
    finally:
        rv.SERIALIZERS = saved
    facts["inner"] = inner_names(image_)
    if facts["inner"]["3"] != ["LedgerUpdate", "users", "delta"]:
        raise Failure("inner variant 3 keys %s" % facts["inner"]["3"])
    # The two record drops are one instruction sequence apart from RIP-relative operands.
    a = decode_range(image_, rv.RECORD_DROP, 0x51C16C8)
    b = decode_range(image_, ELEMENT_DROP, FDE_ENDS[ELEMENT_DROP])
    differ = [(p.va, q.va) for p, q in zip(a, b) if (p.op, p.size) != (q.op, q.size)]
    if len(a) != len(b) or differ:
        raise Failure("record drops differ in shape: %s" % differ[:3])
    facts["record_drops"] = dict(instructions=len(a), pair="%#x/%#x" % (rv.RECORD_DROP, ELEMENT_DROP))
    for name, patches in CONTROLS:
        for va in patches:
            if not DRAIN <= va < FDE_ENDS[DRAIN]:
                raise Failure("control %s outside 0x51fd0d0" % name)
    return facts


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image_ = load_image()
    relative = image_.relative()
    x.decode = rv.decode_local
    try:
        facts = check_static(image_, relative)
        text, rows = derive(image_, relative)
        by = {row["scenario"]: row for row in rows}
        halted = [name for name, row in by.items() if row["writers"] == "halt"]
        if halted:
            raise Failure("baseline halted: %s (%s)" % (halted, by[halted[0]]["line"]))
        # The shifted local_time equals the recorder's: its oracle row for CLOCK_B, its sweep rows otherwise.
        shifted = {line.split("\t")[1]: line.split("\t")[2] for line in SWEEP.read_text().splitlines()[1:]}
        for line in RECORDER_ORACLE.read_text().splitlines()[1:]:
            cells = dict(zip(rv.COLUMNS, line.split("\t")))
            if cells["delta_row"] == rv.SWEEP_DELTA and cells["state"] == rv.SWEEP_BASE:
                shifted[cells["clocks"].split(",")[1]] = cells["block_line"].split(";")[0].split("=")[1]
        for name in ("drained_shift", "drained_shift_midnight", "drained_shift_max"):
            local = by[name]["line"].split(";")[0].split("=")[1]
            if shifted.get(by[name]["clock"]) != local:
                raise Failure("%s local_time %s differs from the recorder's %s" % (
                    name, local, shifted.get(by[name]["clock"])))
        # The flag adds only the sync calls; without sync handles it changes nothing.
        flagless = [c for c in COLUMNS if c not in ("scenario", "flag", "syncs")]
        for flagged in ("drained_flag", "drained_flag_sync"):
            if any(by[flagged][c] != by["drained"][c] for c in flagless):
                raise Failure("%s differs from drained outside the syncs" % flagged)
        controls = []
        for name, patches in CONTROLS:
            mutated, _ = derive(image_, relative, patches)
            changed = sum(1 for a, b in zip(text.splitlines(), mutated.splitlines()) if a != b)
            if not changed:
                raise Failure("control %s left the oracle unchanged" % name)
            controls.append(dict(name=name, patches={"%#x" % va: "%#04x->%#04x" % (image_.blob[image_.offset(va)], v)
                                                     for va, v in patches.items()}, rows_changed=changed))
            print("control %-28s %s: %d rows changed" % (name, controls[-1]["patches"], changed))
    finally:
        x.decode = rv.SHARED_DECODE
    layout = by["all_buffered"]
    record = dict(target=SHA256, facts=facts, scenarios=len(rows), controls=controls,
                  writers={name: row["writers"] for name, row in by.items()},
                  layout=dict(writers=layout["writers"], releases=layout["releases"], others=layout["others"]))
    record_text = json.dumps(record, indent=1, sort_keys=True) + "\n"
    if args.write:
        ORACLE.write_text(text)
        RECORDS.write_text(record_text)
    elif ORACLE.read_text() != text or RECORDS.read_text() != record_text:
        raise Failure("oracle.tsv or records.json differs from the derived files")
    print("target %s" % SHA256)
    print("keys %s" % facts["keys"])
    print("inner variants %s" % ", ".join("%s=%s" % (k, v[0]) for k, v in sorted(facts["inner"].items())))
    for row in rows:
        print("%-22s now=%s writers=%s after=%s releases=%s syncs=%s" % (
            row["scenario"], row["now_calls"], row["writers"], row["after"], row["releases"][:90], row["syncs"]))
    print("scenarios %d, controls detected %d/%d" % (len(rows), len(controls), len(CONTROLS)))
    print("oracle.tsv %s" % ("written" if args.write else "matches"))
    print("PASS")


if __name__ == "__main__":
    try:
        main()
    except Failure as error:
        print("FAIL:", error)
        sys.exit(1)
