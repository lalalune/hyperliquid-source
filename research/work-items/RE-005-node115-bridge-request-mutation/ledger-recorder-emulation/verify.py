#!/usr/bin/env python3
"""RE-005 #3917: interpreted record path of the node #115 ledger collector 0x51fb310 and recorder 0x51ca4e0.

Static only. The pinned ELF is read and interpreted by tools/x86_115.py; it is never executed. The collector
0x51fb310 is the sink that the recording instantiation 0x54f2840 calls through slot 0x64ebc18 with RDI =
state +0x7c0. Its arguments are taken from the seven decision rows of 0x54f2840 in
../finalized-withdrawal-emulation/oracle.tsv (users, block time, hash and the withdraw delta; delta bytes
32..0xb0 stay unwritten). The collector, the recorder 0x51ca4e0, the record drop 0x51c15a0, the delta drop
0x51c1890 and the chrono helpers 0x15ed960, 0x162a9a0 and 0x16290d0 run as target bytes. The wall clock
behind slot 0x64e0990 (0x1629690), the two line writers 0x4e3c5a0 and 0x4e3be20, the Vec growth behind slot
0x64ebbd8 (0x5962a80), dealloc and memcpy are recording stubs. The recorder state is varied over the
encodings the code distinguishes. Byte patches of the interpreted code must each change the derived oracle.

The clock sweep (clock_sweep.tsv) reruns the `decide` row in the `block_line_shift` state with clock 2 replaced by
each reading of a grid: sub-second values around the carry (0.9e9) and leap-second (1e9, 1.9e9) bounds, the last
day(s) of every year class 2000..2399 (all 400 entries of chrono's YEAR_TO_FLAGS at 0x46be3b) and the year limits.
Only local_time may differ from the base row. Its byte controls patch the compares of 0x162a9a0 and 0x16290d0 and
one YEAR_TO_FLAGS byte; each must change the sweep.

Without --write the derived oracle and sweep must equal oracle.tsv and clock_sweep.tsv, and the record must equal
records.json.

    python3 research/work-items/RE-005-node115-bridge-request-mutation/ledger-recorder-emulation/verify.py [--write]
"""

import argparse
import csv
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402
from x86_115 import (  # noqa: E402
    HEAP_BASE, R8, RAX, RBX, RCX, RDI, RDX, RSI, SHA256, Halt, Machine, decode_range, load_image,
)

DELTAS = HERE.parent / "finalized-withdrawal-emulation" / "oracle.tsv"
ORACLE = HERE / "oracle.tsv"
SWEEP = HERE / "clock_sweep.tsv"
RECORDS = HERE / "records.json"

COLLECTOR, RECORDER, RECORD_DROP, DELTA_DROP = 0x51FB310, 0x51CA4E0, 0x51C15A0, 0x51C1890
WRITE_RECORD, WRITE_STAMPED = 0x4E3C5A0, 0x4E3BE20
SECONDS, TIME_ADD, DATE_ADD = 0x15ED960, 0x162A9A0, 0x16290D0
NOW, GROW, DEALLOC, CLEANUP = 0x1629690, 0x5962A80, 0x635DE30, 0x1680CAB
FDE_ENDS = {COLLECTOR: 0x51FB49A, RECORDER: 0x51CA7C4, RECORD_DROP: 0x51C16C8, DELTA_DROP: 0x51C19FB,
            WRITE_RECORD: 0x4E3C77D, WRITE_STAMPED: 0x4E3BFFD, SECONDS: 0x15EDB81, TIME_ADD: 0x162AB02,
            DATE_ADD: 0x16292FC, NOW: 0x1629795, GROW: 0x5962AE4}
NOW_SLOT, GROW_SLOT, SECONDS_SLOT, TIME_ADD_SLOT = 0x64E0990, 0x64EBBD8, 0x64E0F70, 0x64E0F78
DATE_ADD_SLOT, DEALLOC_SLOT, CLEANUP_SLOT, SINK_SLOT, MEMCPY_SLOT = 0x64E0AA0, 0x64DF4A0, 0x64DF4C0, 0x64EBC18, 0x64DF508
RELATIVE_SLOTS = {NOW_SLOT: NOW, GROW_SLOT: GROW, SECONDS_SLOT: SECONDS, TIME_ADD_SLOT: TIME_ADD,
                  DATE_ADD_SLOT: DATE_ADD, DEALLOC_SLOT: DEALLOC, CLEANUP_SLOT: CLEANUP, SINK_SLOT: COLLECTOR}
MEMCPY_MARK = 0x7700000508          # GLOB_DAT memcpy@GLIBC_2.14 (symbol 7) has no file target
TENTH_AT, CLOCK_MAX_AT = 0x4593E0, 0x4679D0
REAL = frozenset({RECORDER, RECORD_DROP, DELTA_DROP, SECONDS, TIME_ADD, DATE_ADD})

MIN = 1 << 63
STATE = HEAP_BASE + 0x20000         # the recording Exchange-like state, RSI of 0x54f2840
SELF = STATE + 0x7C0                # RDI of the collector (0x54f2840 passes state +0x7c0)
RECORDER_AT = SELF + 0x798          # RDI of the recorder: state +0xf58
MODE_AT = RECORDER_AT + 0xB0        # self +0x848: niche word / Vec capacity, then pointer and length
BLOCK_NUMBER_AT, BLOCK_TIME_AT, SHIFT_AT = SELF + 0xB50, SELF + 0xB58, SELF + 0xB68
ARGS = HEAP_BASE + 0x2000
USERS_HDR, TIME_IN, HASH_IN, DELTA_IN = ARGS, ARGS + 0x20, ARGS + 0x40, ARGS + 0x80
USERS = HEAP_BASE + 0x200000
BUFFER, GROWN = HEAP_BASE + 0x100000, HEAP_BASE + 0x180000
DANGLING = 8                        # NonNull::dangling() of an empty Vec of 8-aligned records
RECORD, STAMPED = 0xF8, 0x118
BLOCK_NUMBER = 0x0123456789ABCDEF
CANARY = 0xA5


def days_before(year):
    p = year - 1
    return 365 * p + p // 4 - p // 100 + p // 400


def is_common(year):
    return year % 4 != 0 or (year % 100 == 0 and year % 400 != 0)


def date_word(year, ordinal):
    """chrono's packed NaiveDate: year << 13 | ordinal << 4 | flags (common-year bit, weekday code)."""
    weekday = ((days_before(year) - 1) % 7 + 6) % 7 + 1
    return (year << 13 | ordinal << 4 | int(is_common(year)) << 3 | weekday) & 0xFFFFFFFF


def clock(year, ordinal, seconds, nanos):
    return struct.pack("<III", date_word(year, ordinal), seconds, nanos)


CLOCK_A = clock(2026, 351, 23415, 123456789)          # 2026-12-17 06:30:15.123456789
CLOCK_B = clock(2026, 351, 23415, 987654321)          # 2026-12-17 06:30:15.987654321
CLOCK_MIDNIGHT = clock(2026, 365, 86399, 950000000)   # 2026-12-31 23:59:59.95
CLOCK_LEAP = clock(2028, 59, 86399, 999999999)        # 2028-02-28 23:59:59.999999999
CLOCK_LEAP_YEAR_END = clock(2028, 365, 86399, 950000000)  # 2028-12-30 23:59:59.95
CLOCK_NEAR_MAX = clock(262142, 365, 86399, 950000000)
# chrono marks a leap second with nanoseconds 1e9 or more. The wall-clock stub may return one; Utc::now does not.
CLOCK_LEAP_STAYS = clock(2026, 365, 86399, 1500000000)
CLOCK_LEAP_LEAVES = clock(2026, 365, 86399, 1950000000)
BLOCK_TIME = clock(2026, 350, 100, 5)                 # Option<NaiveDateTime> Some at self +0xb58
NO_BLOCK_TIME = struct.pack("<III", 0, 100, 5)        # date word 0: None

# (name, word at self +0x798, mode (kind, capacity, length), block time at self +0xb58, shift byte, clocks)
STATES = (
    ("none", MIN, ("event_line", 0, 0), BLOCK_TIME, 1, (CLOCK_A, CLOCK_B)),
    ("none_buffer", MIN, ("buffer", 4, 1), BLOCK_TIME, 0, (CLOCK_A, CLOCK_B)),
    ("some_min_plus_1_event_line", MIN + 1, ("event_line", 0, 0), BLOCK_TIME, 0, (CLOCK_A, CLOCK_B)),
    ("event_line", 0x30, ("event_line", 0, 0), BLOCK_TIME, 0, (CLOCK_A, CLOCK_B)),
    ("event_line_shift", 0x30, ("event_line", 0, 0), BLOCK_TIME, 1, (CLOCK_A, CLOCK_B)),
    ("buffer_room", 0x30, ("buffer", 4, 1), BLOCK_TIME, 0, (CLOCK_A, CLOCK_B)),
    ("buffer_room_shift", 0x30, ("buffer", 4, 1), BLOCK_TIME, 1, (CLOCK_A, CLOCK_B)),
    ("buffer_last_slot", 0x30, ("buffer", 4, 3), NO_BLOCK_TIME, 0, (CLOCK_A, CLOCK_B)),
    ("buffer_full", 0x30, ("buffer", 1, 1), BLOCK_TIME, 0, (CLOCK_A, CLOCK_B)),
    ("buffer_empty", 0x30, ("buffer", 0, 0), BLOCK_TIME, 0, (CLOCK_A, CLOCK_B)),
    ("block_line_no_block_time", 0x30, ("block_line", 0, 0), NO_BLOCK_TIME, 1, (CLOCK_A, CLOCK_B)),
    ("block_line", 0x30, ("block_line", 0, 0), BLOCK_TIME, 0, (CLOCK_A, CLOCK_B)),
    ("block_line_shift", 0x30, ("block_line", 0, 0), BLOCK_TIME, 1, (CLOCK_A, CLOCK_B)),
    ("block_line_shift_0x80", 0x30, ("block_line", 0, 0), BLOCK_TIME, 0x80, (CLOCK_A, CLOCK_B)),
    ("block_line_shift_midnight", 0x30, ("block_line", 0, 0), BLOCK_TIME, 1, (CLOCK_A, CLOCK_MIDNIGHT)),
    ("block_line_shift_leap_day", 0x30, ("block_line", 0, 0), BLOCK_TIME, 1, (CLOCK_A, CLOCK_LEAP)),
    ("block_line_shift_leap_year_day_366", 0x30, ("block_line", 0, 0), BLOCK_TIME, 1, (CLOCK_A, CLOCK_LEAP_YEAR_END)),
    ("block_line_shift_max", 0x30, ("block_line", 0, 0), BLOCK_TIME, 1, (CLOCK_A, CLOCK_NEAR_MAX)),
    ("block_line_shift_leap_second_stays", 0x30, ("block_line", 0, 0), BLOCK_TIME, 1, (CLOCK_A, CLOCK_LEAP_STAYS)),
    ("block_line_shift_leap_second_leaves", 0x30, ("block_line", 0, 0), BLOCK_TIME, 1, (CLOCK_A, CLOCK_LEAP_LEAVES)),
)
COLUMNS = ("delta_row", "state", "users", "len", "cap", "time", "hash", "delta", "recorder", "mode", "block_number",
           "block_time", "shift", "clocks", "now_calls", "event_line", "block_line", "buffer", "releases", "drops")

# Field keys of the two line formats: (writer, line writer, serializer, ((key address, key, field offset), ...)).
# The field offset is the RCX the serializer passes with the key: rbx+offset, rbx being the serialized value.
SERIALIZERS = (
    (WRITE_RECORD, 0x50E24F0, 0x51CB290, ((0x459E8C, b"time", 0xE8), (0x459EB4, b"hash", 0xC8),
                                          (0x91FB18, b"inner", 0))),
    (WRITE_STAMPED, 0x50E1D60, 0x51CE1A0, ((0x91FCA4, b"local_time", 0x100), (0x91FAEB, b"block_time", 0x10C),
                                           (0x91FCAE, b"block_number", 0xF8), (0x91FCBA, b"events", 0))),
)

# (name, address, original byte, patched byte)
CONTROLS = (
    ("collector_jno_to_jo", 0x51FB370, 0x71, 0x70),
    ("collector_shift_from_0xb69", 0x51FB3A1, 0x68, 0x69),
    ("collector_time_from_plus_4", 0x51FB3C8, 0x00, 0x04),
    ("recorder_event_line_je_to_jne", 0x51CA517, 0x74, 0x75),
    ("recorder_buffer_cmp_2", 0x51CA51C, 0x01, 0x02),
    ("recorder_stride_0xf0", 0x51CA544, 0xF8, 0xF0),
    ("recorder_block_time_from_0xc", 0x51CA585, 0x08, 0x0C),
    ("recorder_shift_je_to_jne", 0x51CA5A7, 0x84, 0x85),
    ("recorder_block_number_lane_0x120", 0x51CA746, 0x28, 0x20),
)

# Clock sweep: the decide row in this state, clock 2 replaced by each reading below.
SWEEP_DELTA, SWEEP_BASE = "decide", "block_line_shift"
SWEEP_COLUMNS = ("case", "clock", "local_time", "reading")
# Sub-second values: no carry, the carry bound (0.9e9 + 0.1e9 = 1e9), the leap-second test (frac >= 1e9) and the
# leave bound (frac >= 2e9 - 0.1e9).
SWEEP_NANOS = (0, 1, 123456789, 500000000, 899999999, 900000000, 900000001, 987654321, 999999999, 1000000000,
               1000000001, 1500000000, 1899999999, 1900000000, 1900000001, 1950000000, 1999999999)
# (year, ordinal, seconds, nanos) beyond the year classes 2000..2399: before year 1, centuries outside the grid and
# both year limits (chrono keeps years -262143..262142; 0x4679d0 is the maximum).
SWEEP_LIMITS = (
    (1, 365, 86399, 950000000), (0, 366, 86399, 950000000), (0, 365, 86399, 950000000),
    (-1, 365, 86399, 950000000), (-100, 365, 86399, 950000000), (-101, 365, 86399, 950000000),
    (-400, 366, 86399, 950000000), (-401, 365, 86399, 950000000), (1699, 365, 86399, 950000000),
    (1899, 365, 86399, 950000000), (1999, 365, 86399, 950000000), (262141, 365, 86399, 950000000),
    (262142, 364, 86399, 950000000), (262142, 365, 86398, 950000000), (262142, 365, 86399, 850000000),
    (262142, 365, 86399, 950000000), (262142, 365, 86399, 1500000000), (262142, 365, 86399, 1950000000),
    (-262143, 1, 0, 0), (-262143, 365, 86399, 950000000),
)
YEAR_TO_FLAGS = 0x46BE3B            # chrono YEAR_TO_FLAGS[year mod 400], read by 0x16290d0 at 0x1629270

# (name, code patches, data patches): each must change clock_sweep.tsv.
SWEEP_CONTROLS = (
    ("leap_test_cmp_1e9_plus_1", {0x162A9CB: 0x01}, {}),            # cmp esi, 0x3b9aca00 -> 0x3b9aca01
    ("leap_leave_setl_to_setle", {0x162A9E9: 0x9E}, {}),            # frac < 2e9 - 0.1e9 -> <=
    ("carry_cmp_1e9", {0x162AA27: 0x00, 0x162AA28: 0xCA}, {}),       # cmp esi, 0x3b9ac9ff -> 0x3b9aca00
    ("carry_jbe_to_jb", {0x162AA2B: 0x72}, {}),                     # carry from 999999999 on
    ("day_366_flag_bit_2", {0x16290F4: 0x1D}, {}),                  # shl edx, 0x1c -> 0x1d (bit 2, not 3)
    ("max_year_262141", {0x162925B: 0x02}, {}),                     # add esi, 0xfffc0001 -> 0xfffc0002
    ("year_flags_2100_leap", {}, {YEAR_TO_FLAGS + 100: 0x0B ^ 0x08}),  # 2100 marked leap
)


def sweep_cases():
    """(case, clock) pairs of the sweep, in file order."""
    cases = []
    for year, ordinal in ((2026, 182), (2026, 365)):
        for seconds in (23415, 23459, 86398, 86399):
            for nanos in SWEEP_NANOS:
                cases.append(("subsec", year, ordinal, seconds, nanos))
    for year in range(2000, 2400):
        if not is_common(year):
            cases.append(("year_class", year, 365, 86399, 950000000))
        cases.append(("year_class", year, 365 if is_common(year) else 366, 86399, 950000000))
    cases.extend(("limit",) + case for case in SWEEP_LIMITS)
    return [("%s:%d-%03d:%05d+%d" % case, clock(*case[1:])) for case in cases]


def show_clock(text):
    """A packed reading as year-ordinal/flags seconds+nanos."""
    word, seconds, nanos = struct.unpack("<III", bytes.fromhex(text))
    year = word >> 13 if word < 1 << 31 else (word >> 13) - (1 << 19)
    return "%d-%03d/%x %05d+%d" % (year, word >> 4 & 0x1FF, word & 0xF, seconds, nanos)


class Failure(Exception):
    pass


# The shared decoder (tools/x86_115.py, pinned by RE-003) stops at `shld r/m64, r64, cl` (48 0f a5), which
# 0x15ed960 executes at 0x15eda7e. As in RE-008-node115-advance-round-emulation, only that form is decoded
# here: the bytes are re-decoded as the 0f ad (shrd by cl) form the shared decoder models and the operation is
# renamed; Machine.step executes shld with a CL count. Every local site is recorded.
SHARED_DECODE = x.decode
LOCAL_SITES = {}


def decode_local(read, va):
    try:
        return SHARED_DECODE(read, va)
    except x.EvidenceError:
        raw = bytes(read(va, 16))
    if raw[:3] != b"\x48\x0f\xa5":
        raise x.EvidenceError("undecodable form at %#x: %s" % (va, raw[:6].hex()))
    sub = raw[:2] + b"\xad" + raw[3:]
    row = SHARED_DECODE(lambda at, count: sub[at - va:at - va + count], va)
    if row.op != "shrd" or row.target is not None:
        raise Failure("shld by cl at %#x" % va)
    row.op = "shld"
    LOCAL_SITES[va] = raw[:row.size].hex()
    return row


def delta_rows():
    rows = []
    with DELTAS.open() as handle:
        for row in csv.DictReader(handle, delimiter="\t"):
            if row["fn"] == "0x54f2840" and row["sink"] != "-":
                fields = dict(part.split("=", 1) for part in row["sink"].split(";"))
                rows.append(dict(name=row["scenario"], **fields))
    if len(rows) != 7:
        raise Failure("expected 7 decision rows of 0x54f2840, found %d" % len(rows))
    return rows


def record_lanes(mem, at):
    cap, pointer, length = (mem.read(at + 8 * index, 8) for index in range(3))
    users = mem.bytes_at(pointer, 20 * length).hex() if pointer == USERS else "ptr=%#x" % pointer
    tail = mem.bytes_at(at + 0x18 + 32, 0xB0 - 32)
    return "users=%s;len=%d;cap=%d;delta=%s;tail=%s;hash=%s;time=%s;pad=%s" % (
        users, length, cap, mem.bytes_at(at + 0x18, 32).hex(),
        "unwritten" if tail == bytes([CANARY]) * len(tail) else tail.hex(),
        mem.bytes_at(at + 0xC8, 32).hex(), mem.bytes_at(at + 0xE8, 12).hex(), mem.bytes_at(at + 0xF4, 4).hex())


def run(image_, relative, source, state, patches=None, data=None):
    name, word0, (kind, cap, length), since, shift, clocks = state
    m = Machine(image_, patches)
    m.memory.reset()
    mem = m.memory
    for slot, target in RELATIVE_SLOTS.items():
        mem.statics[slot] = relative[slot]
    mem.statics[MEMCPY_SLOT] = MEMCPY_MARK
    for va, value in (data or {}).items():      # one-byte data patches (sweep controls); Memory.bytes_at serves them
        mem.statics[va] = value
    users = bytes.fromhex(source["users"])
    mem.put_bytes(USERS, users)
    mem.write(USERS_HDR, 8, int(source["cap"]))
    mem.write(USERS_HDR + 8, 8, USERS)
    mem.write(USERS_HDR + 16, 8, int(source["len"]))
    mem.put_bytes(TIME_IN, bytes.fromhex(source["time"]))
    mem.put_bytes(HASH_IN, bytes.fromhex(source["hash"]))
    mem.put_bytes(DELTA_IN, bytes.fromhex(source["delta"]))          # bytes 32..0xb0 stay 0xa5
    mem.put_bytes(RECORDER_AT, bytes((0x40 + 3 * index) & 0xFF for index in range(0xB0)))
    mem.write(RECORDER_AT, 8, word0)
    if kind == "event_line":
        mode = (MIN, 0x5A5A5A5A5A5A5A5A, 0x5A5A5A5A5A5A5A5A)
    elif kind == "block_line":
        mode = (MIN + 2, 0x5A5A5A5A5A5A5A5A, 0x5A5A5A5A5A5A5A5A)
    else:
        mode = (cap, BUFFER if cap else DANGLING, length)
        for index in range(length):
            mem.put_bytes(BUFFER + RECORD * index, bytes([0x10 + index]) * RECORD)
    for index, value in enumerate(mode):
        mem.write(MODE_AT + 8 * index, 8, value)
    mem.write(BLOCK_NUMBER_AT, 8, BLOCK_NUMBER)
    mem.put_bytes(BLOCK_TIME_AT, since)
    mem.write(SHIFT_AT, 1, shift)
    before = bytes(mem.heap[STATE - HEAP_BASE:STATE - HEAP_BASE + 0x1400])
    events, out = [], dict(event_line="-", block_line="-")
    reads = []

    def now(mm):
        if len(reads) >= len(clocks):
            raise Failure("%s: more than %d clock reads" % (name, len(clocks)))
        mem.put_bytes(mm.regs[RDI], clocks[len(reads)])
        reads.append(mm.regs[RDI])
        events.append("now")

    def memcpy(mm):
        mem.copy(mm.regs[RDI], mm.regs[RSI], mm.regs[RDX])
        mm.regs[RAX] = mm.regs[RDI]

    def dealloc(mm):
        target = "users" if mm.regs[RDI] == USERS else "%#x" % mm.regs[RDI]
        events.append("dealloc:%s:%#x:%d" % (target, mm.regs[RSI], mm.regs[RDX]))

    def grow(mm):
        if mm.regs[RDI] != MODE_AT:
            raise Failure("%s: grow of %#x" % (name, mm.regs[RDI]))
        old_cap, old_ptr, old_len = (mem.read(MODE_AT + 8 * index, 8) for index in range(3))
        new_cap = max(2 * old_cap, old_cap + 1, 4)      # stub contract: std RawVec amortized growth
        if old_len:
            mem.copy(GROWN, old_ptr, RECORD * old_len)
        mem.write(MODE_AT, 8, new_cap)
        mem.write(MODE_AT + 8, 8, GROWN)
        events.append("grow:%d->%d" % (old_cap, new_cap))

    def write_record(mm):
        if mm.regs[RDI] != RECORDER_AT:
            raise Failure("%s: record writer receiver %#x" % (name, mm.regs[RDI]))
        clock_at = reads.index(mm.regs[RSI]) if mm.regs[RSI] in reads else -1
        out["event_line"] = "now=%s;clock=%d;%s" % (mem.bytes_at(mm.regs[RSI], 12).hex(), clock_at + 1,
                                                record_lanes(mem, mm.regs[RDX]))
        events.append("event_line")

    def write_stamped(mm):
        if mm.regs[RDI] != RECORDER_AT:
            raise Failure("%s: stamped writer receiver %#x" % (name, mm.regs[RDI]))
        at = mm.regs[RDX]
        stamp = mem.bytes_at(mm.regs[RSI], 12)
        if mem.bytes_at(at + 0x100, 12) != stamp:
            raise Failure("%s: stamp lane differs from the stamp argument" % name)
        out["block_line"] = "local_time=%s;block_number=%s;block_time=%s;%s" % (
            stamp.hex(), mem.bytes_at(at + 0xF8, 8).hex(), mem.bytes_at(at + 0x10C, 12).hex(), record_lanes(mem, at))
        events.append("block_line")

    m.real = REAL
    m.calls = {WRITE_RECORD: write_record, WRITE_STAMPED: write_stamped}
    m.slots = {relative[NOW_SLOT]: now, relative[GROW_SLOT]: grow, relative[DEALLOC_SLOT]: dealloc,
               MEMCPY_MARK: memcpy}
    m.run(COLLECTOR, {RDI: SELF, RSI: USERS_HDR, RDX: TIME_IN, RCX: HASH_IN, R8: DELTA_IN})
    after = bytes(mem.heap[STATE - HEAP_BASE:STATE - HEAP_BASE + 0x1400])
    changed = sorted({(index // 8) * 8 for index in range(len(before)) if before[index] != after[index]})
    buffer = "-"
    if kind == "buffer" and word0 != MIN:
        new_cap, pointer, new_len = (mem.read(MODE_AT + 8 * index, 8) for index in range(3))
        kept = all(mem.bytes_at(pointer + RECORD * index, RECORD) == bytes([0x10 + index]) * RECORD
                   for index in range(length))
        buffer = "len=%d;grew=%s;kept=%s;%s" % (new_len, "yes" if new_cap != cap else "no", "yes" if kept else "no",
                                               record_lanes(mem, pointer + RECORD * (new_len - 1)))
    allowed = {MODE_AT - STATE, MODE_AT + 8 - STATE, MODE_AT + 16 - STATE} if kind == "buffer" else set()
    stray = [offset for offset in changed if offset not in allowed]
    if stray:
        raise Failure("%s: state written at %s" % (name, ", ".join("+%#x" % offset for offset in stray)))
    drops = [label for address, label in ((RECORD_DROP, "record"), (DELTA_DROP, "delta")) if address in m.seen]
    return dict(now_calls=str(len(reads)), event_line=out["event_line"], block_line=out["block_line"], buffer=buffer,
                releases=";".join(e for e in events if e.startswith("dealloc")) or "none",
                drops=",".join(drops) or "none", events=events)


def derive(image_, relative, patches=None):
    rows, lines = [], ["\t".join(COLUMNS)]
    for source in delta_rows():
        for state in STATES:
            name, word0, (kind, cap, length), since, shift, clocks = state
            try:
                result = run(image_, relative, source, state, patches)
            except Halt as error:
                result = dict(now_calls="-", event_line="halt", block_line=str(error), buffer="-", releases="-", drops="-",
                              events=[])
            row = dict(delta_row=source["name"], state=name, users=source["users"], len=source["len"],
                       cap=source["cap"], time=source["time"], hash=source["hash"], delta=source["delta"],
                       recorder="%#x" % word0,
                       mode=kind if kind != "buffer" else "buffer:%d/%d" % (length, cap),
                       block_number="%#x" % BLOCK_NUMBER, block_time=since.hex(), shift="%#x" % shift,
                       clocks=",".join(c.hex() for c in clocks), **result)
            rows.append(row)
            lines.append("\t".join(row[column] for column in COLUMNS))
    return "\n".join(lines) + "\n", rows


def derive_sweep(image_, relative, patches=None, data=None):
    """Rerun the SWEEP_DELTA row in the SWEEP_BASE state for each sweep reading as clock 2."""
    source = next(row for row in delta_rows() if row["name"] == SWEEP_DELTA)
    name, word0, mode, since, shift, clocks = next(state for state in STATES if state[0] == SWEEP_BASE)
    rows, lines = [], ["\t".join(SWEEP_COLUMNS)]
    for case, reading in sweep_cases():
        try:
            result = run(image_, relative, source, (case, word0, mode, since, shift, (clocks[0], reading)),
                         patches, data)
            stamp, rest = result["block_line"].split(";", 1)
            local = stamp.split("=", 1)[1] if stamp.startswith("local_time=") else "missing"
            rest = "%s|%s|%s" % (result["now_calls"], ">".join(result["events"]), rest)
        except Halt as error:
            local, rest = "halt", str(error)
        rows.append(dict(case=case, clock=reading.hex(), local_time=local, rest=rest))
        lines.append("\t".join((case, reading.hex(), local, show_clock(local) if len(local) == 24 else "-")))
    return "\n".join(lines) + "\n", rows


def calls_of(image_, start):
    return {row.target for row in decode_range(image_, start, image_.exact_fde(start)[1]) if row.op == "call"}


def check_keys(image_):
    """Each key is loaded into RSI with its length in EDX and the field pointer in RCX before one call."""
    found = {}
    for writer, liner, serializer, keys in SERIALIZERS:
        if liner not in calls_of(image_, writer) or serializer not in calls_of(image_, liner):
            raise Failure("call chain %#x -> %#x -> %#x" % (writer, liner, serializer))
        rows = decode_range(image_, serializer, image_.exact_fde(serializer)[1])
        calls = [index for index, row in enumerate(rows) if row.op == "call"]
        order = []
        for index, row in enumerate(rows):
            if row.op != "lea" or row.a != ("r", RSI) or row.b[1] is not None:
                continue
            match = [key for key in keys if key[0] == row.b[4]]
            if not match:
                continue
            address, text, offset = match[0]
            low = max([call + 1 for call in calls if call < index] or [0])
            high = min(call for call in calls if call > index)
            window = rows[low:high]
            length = [r.b[1] for r in window if r.op == "mov" and r.a == ("r", RDX) and r.b[0] == "i"]
            field = [r.b[4] for r in window if r.op == "lea" and r.a == ("r", RCX) and r.b[1] == RBX and r.b[2] is None]
            field += [0 for r in window if r.op == "mov" and r.a == ("r", RCX) and r.b == ("r", RBX)]
            blob = image_.blob[image_.offset(address):image_.offset(address) + len(text)]
            if blob != text or length != [len(text)] or field != [offset]:
                raise Failure("key %s in %#x: %r %s %s" % (text, serializer, blob, length, field))
            order.append("%s@+%#x" % (text.decode(), offset))
        if [item.split("@")[0] for item in order] != [key[1].decode() for key in keys]:
            raise Failure("keys of %#x: %s" % (serializer, order))
        found["%#x>%#x>%#x" % (writer, liner, serializer)] = order
    return found


def check_static(image_, relative):
    facts = {"keys": check_keys(image_)}
    for start, end in FDE_ENDS.items():
        if image_.exact_fde(start) != (start, end):
            raise Failure("FDE of %#x" % start)
    for start in (COLLECTOR, RECORDER):
        facts["%#x" % start] = len(decode_range(image_, start, FDE_ENDS[start]))
    for slot, target in RELATIVE_SLOTS.items():
        if relative.get(slot) != target:
            raise Failure("slot %#x relocates to %s" % (slot, relative.get(slot)))
    memcpy = [(kind, addend, symbol) for slot, kind, addend, symbol in image_.relocations() if slot == MEMCPY_SLOT]
    if memcpy != [(6, 0, 7)]:
        raise Failure("memcpy slot relocation %s" % memcpy)
    tenth = struct.unpack_from("<d", image_.blob, image_.offset(TENTH_AT))[0]
    clock_max = image_.blob[image_.offset(CLOCK_MAX_AT):image_.offset(CLOCK_MAX_AT) + 12]
    if tenth != 0.1 or clock_max != struct.pack("<III", date_word(262142, 365), 86399, 999999999):
        raise Failure("constants at %#x/%#x" % (TENTH_AT, CLOCK_MAX_AT))
    facts["clock_max"] = clock_max.hex()
    for name, va, original, _ in CONTROLS:
        if image_.blob[image_.offset(va)] != original:
            raise Failure("control %s expects %#x at %#x" % (name, original, va))
    # The 400 flag bytes at 0x46be3b are the flags date_word gives 1 January of each year class (2000 + index).
    flags = image_.blob[image_.offset(YEAR_TO_FLAGS):image_.offset(YEAR_TO_FLAGS) + 400]
    if list(flags) != [date_word(2000 + index, 1) & 0xF for index in range(400)]:
        raise Failure("YEAR_TO_FLAGS at %#x differs from date_word" % YEAR_TO_FLAGS)
    facts["year_to_flags"] = dict(address="%#x" % YEAR_TO_FLAGS, entries=400, common=sum(f >> 3 & 1 for f in flags))
    for name, code, data in SWEEP_CONTROLS:
        for va in list(code) + list(data):
            owner = TIME_ADD if TIME_ADD <= va < FDE_ENDS[TIME_ADD] else DATE_ADD if DATE_ADD <= va < FDE_ENDS[DATE_ADD] \
                else YEAR_TO_FLAGS if YEAR_TO_FLAGS <= va < YEAR_TO_FLAGS + 400 else None
            if owner is None:
                raise Failure("sweep control %s patches %#x outside 0x162a9a0, 0x16290d0 and the flag table" % (name, va))
    return facts


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image_ = load_image()
    relative = image_.relative()
    x.decode = decode_local
    try:
        facts = check_static(image_, relative)
        text, rows = derive(image_, relative)
        halted = [(row["delta_row"], row["state"], row["block_line"]) for row in rows if row["event_line"] == "halt"]
        if halted:
            raise Failure("baseline halted: %s" % halted[:3])
        # The byte at self +0xb68 only acts in a block line with a block time; 1 and 0x80 act alike.
        outputs = {(row["delta_row"], row["state"]): tuple(row[c] for c in COLUMNS[14:]) for row in rows}
        for shifted, plain in (("event_line_shift", "event_line"), ("buffer_room_shift", "buffer_room"),
                               ("block_line_shift_0x80", "block_line_shift")):
            if any(outputs[(d, shifted)] != outputs[(d, plain)] for d, _ in outputs):
                raise Failure("%s differs from %s" % (shifted, plain))
            print("shift byte: %s == %s" % (shifted, plain))
        controls = []
        for name, va, original, patched in CONTROLS:
            mutated, _ = derive(image_, relative, {va: patched})
            changed = sum(1 for a, b in zip(text.splitlines(), mutated.splitlines()) if a != b)
            if not changed:
                raise Failure("control %s left the oracle unchanged" % name)
            controls.append(dict(name=name, address="%#x" % va, original="%#04x" % original,
                                 patched="%#04x" % patched, rows_changed=changed))
            print("control %-28s %#x %#04x -> %#04x: %d rows changed" % (name, va, original, patched, changed))
        # Clock sweep: only local_time may differ from the base row (same clock reads, events and line lanes).
        base = next(row for row in rows if row["delta_row"] == SWEEP_DELTA and row["state"] == SWEEP_BASE)
        base_rest = "%s|%s|%s" % (base["now_calls"], ">".join(base["events"]), base["block_line"].split(";", 1)[1])
        sweep_text, sweep_rows = derive_sweep(image_, relative)
        odd = [row["case"] for row in sweep_rows if row["rest"] != base_rest or len(row["local_time"]) != 24]
        if odd:
            raise Failure("sweep rows leave the base path: %s" % odd[:3])
        sweep_controls = []
        for name, code, data in SWEEP_CONTROLS:
            _, mutated = derive_sweep(image_, relative, code, data)
            changed = [b["case"] for a, b in zip(sweep_rows, mutated) if (a["local_time"], a["rest"]) != (b["local_time"], b["rest"])]
            if not changed:
                raise Failure("sweep control %s left the sweep unchanged" % name)
            patches = {"%#x" % va: "%#04x->%#04x" % (image_.blob[image_.offset(va)], value)
                       for va, value in sorted({**code, **data}.items())}
            sweep_controls.append(dict(name=name, patches=patches, rows_changed=len(changed), first=changed[0]))
            print("sweep control %-26s %s: %d rows changed, first %s" % (
                name, ",".join("%s %s" % item for item in patches.items()), len(changed), changed[0]))
    finally:
        x.decode = SHARED_DECODE
    classes = {}
    for row in sweep_rows:
        kind = row["case"].split(":")[0]
        classes[kind] = classes.get(kind, 0) + 1
    record = dict(
        target=SHA256, instructions={k: v for k, v in facts.items() if k not in ("clock_max", "keys", "year_to_flags")},
        serializer_keys=facts["keys"],
        clock_max=facts["clock_max"], local_decodes={"%#x" % va: raw for va, raw in sorted(LOCAL_SITES.items())},
        delta_rows=len(rows) // len(STATES), states=len(STATES), rows=len(rows),
        sequences=sorted({"%s:%s" % (row["state"], ">".join(row["events"])) for row in rows}),
        controls=controls,
        clock_sweep=dict(base="%s/%s" % (SWEEP_DELTA, SWEEP_BASE), rows=len(sweep_rows), classes=classes,
                         year_to_flags=facts["year_to_flags"],
                         saturated=sum(1 for row in sweep_rows if row["local_time"] == facts["clock_max"]),
                         controls=sweep_controls),
    )
    record_text = json.dumps(record, indent=1, sort_keys=True) + "\n"
    if args.write:
        ORACLE.write_text(text)
        SWEEP.write_text(sweep_text)
        RECORDS.write_text(record_text)
    else:
        if ORACLE.read_text() != text:
            raise Failure("oracle.tsv differs from the derived oracle")
        if SWEEP.read_text() != sweep_text:
            raise Failure("clock_sweep.tsv differs from the derived sweep")
        if RECORDS.read_text() != record_text:
            raise Failure("records.json differs from the derived record")
    print("target %s" % SHA256)
    for chain, keys in record["serializer_keys"].items():
        print("keys %s: %s" % (chain, ", ".join(keys)))
    print("rows %d (%d delta rows x %d recorder states), controls detected %d/%d" % (
        len(rows), record["delta_rows"], len(STATES), len(controls), len(CONTROLS)))
    for sequence in record["sequences"]:
        print("  " + sequence)
    print("clock sweep %d rows %s, %d saturated, YEAR_TO_FLAGS 400/400 entries, sweep controls detected %d/%d" % (
        len(sweep_rows), classes, record["clock_sweep"]["saturated"], len(sweep_controls), len(SWEEP_CONTROLS)))
    print("oracle.tsv and clock_sweep.tsv %s" % ("written" if args.write else "match"))
    print("PASS")


if __name__ == "__main__":
    try:
        main()
    except Failure as error:
        print("FAIL:", error)
        sys.exit(1)
