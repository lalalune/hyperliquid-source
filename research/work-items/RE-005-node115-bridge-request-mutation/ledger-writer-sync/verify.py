#!/usr/bin/env python3
"""RE-005 #3917: the node #115 drain's sync path and the events-line writer 0x4e3d4a0, interpreted.

Static only. The pinned ELF is read and interpreted by tools/x86_115.py; it is never executed. Five units run as target
bytes under recording stubs (the stub contracts are assumptions, listed in the README):
  lazy    0x14c3950, the lazy append writer, on a 0x38-byte stream W (path String +0, Option<BufWriter<File>> +0x18)
  flush   0x1533e80, the buffer flush, with scripted results of the GLOB_DAT write and __errno_location
  drop    0x14c4d00, the io::Error drop, and its twin 0x1538380 (every row must agree)
  drain   the drain 0x51fd0d0 with lazy, flush and drop real, on recorder +0x798 (W = self +0x7e0)
  writer  0x4e3d4a0, the events-line writer of recorder +0x798, rotation/prepare/release/line stubbed, its tail real
Each byte control patches target bytes and must change at least one row of its unit. The static part also checks who
sets the two bytes that gate 0x4e3d4a0's sync: the constructor 0x51cf360's stores, and a search of .text (numpy and
capstone) for every operand that names the byte 0x64ffe50 or its slot 0x64e0f88.

    python3 research/work-items/RE-005-node115-bridge-request-mutation/ledger-writer-sync/verify.py [--write]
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
from x86_115 import HEAP_BASE, RAX, RDI, RDX, RSI, SHA256, Halt, Machine, decode_range, load_image  # noqa: E402

SPEC = importlib.util.spec_from_file_location("recorder_harness", HERE.parent / "ledger-recorder-emulation" / "verify.py")
rv = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rv)

ORACLE = HERE / "oracle.tsv"
RECORDS = HERE / "records.json"

LAZY, FLUSH, ERROR_DROP, ERROR_DROP_TWIN = 0x14C3950, 0x1533E80, 0x14C4D00, 0x1538380
OPEN_PANIC, OPEN, WRITER_DROP = 0x14C3AC0, 0x15B6B70, 0x14C48D0
EVENTS_WRITER, LINE, RELEASE, ROTATION, PREPARE = 0x4E3D4A0, 0x50E91B0, 0x4E507B0, 0x1546570, 0x14C3B30
SIBLINGS = (0x4E3D2C0, 0x4E3B880)
DRAIN = 0x51FD0D0
# The recorder constructor (../ledger-recorder-constructor/) and its writer helper, which stores +0xaa = 0.
CTOR, WRITER_NEW = 0x51CF360, 0x1546700
FDE_ENDS = {LAZY: 0x14C3AB2, FLUSH: 0x1533FDA, ERROR_DROP: 0x14C4DD1, ERROR_DROP_TWIN: 0x1538451,
            OPEN_PANIC: 0x14C3B27, OPEN: 0x15B6C94, WRITER_DROP: 0x14C4955, EVENTS_WRITER: 0x4E3D67D,
            LINE: 0x50E9334, RELEASE: 0x4E50885, ROTATION: 0x15466F3, PREPARE: 0x14C3C86, DRAIN: 0x51FE96D,
            0x4E3D2C0: 0x4E3D49D, 0x4E3B880: 0x4E3BA5D, CTOR: 0x51D0F70, WRITER_NEW: 0x1546A6A}
ALLOC_SLOT, DEALLOC_SLOT, OOM_SLOT, INDEX_SLOT = 0x64DF480, 0x64DF4A0, 0x64DF498, 0x64DF570
PANIC_SLOT, DISPLAY_SLOT, ROTATION_SLOT, PREPARE_SLOT, EXTRA_SLOT = 0x64DF6B8, 0x64DF4B0, 0x64E0F80, 0x64E0020, 0x64E0F88
MEMCPY_SLOT, MEMMOVE_SLOT, WRITE_SLOT, ERRNO_SLOT, CLOSE_SLOT = 0x64DF508, 0x64DF568, 0x64DFFC0, 0x64DFFC8, 0x64DFE78
EXTRA_BYTE = 0x64FFE50
# slot: (relocation, RELATIVE target or GLOB_DAT symbol)
SLOTS = {ALLOC_SLOT: ("RELATIVE", 0x6355830), DEALLOC_SLOT: ("RELATIVE", 0x635DE30),
         OOM_SLOT: ("RELATIVE", 0x141E264), INDEX_SLOT: ("RELATIVE", 0x16817E0),
         PANIC_SLOT: ("RELATIVE", 0x1680E80), DISPLAY_SLOT: ("RELATIVE", 0x5CA84B0),
         ROTATION_SLOT: ("RELATIVE", ROTATION), PREPARE_SLOT: ("RELATIVE", PREPARE), EXTRA_SLOT: ("RELATIVE", EXTRA_BYTE),
         MEMCPY_SLOT: ("GLOB_DAT", "memcpy"), MEMMOVE_SLOT: ("GLOB_DAT", "memmove"), WRITE_SLOT: ("GLOB_DAT", "write"),
         ERRNO_SLOT: ("GLOB_DAT", "__errno_location"), CLOSE_SLOT: ("GLOB_DAT", "close")}
# Direct calls the record relies on: (site, target).
CALLS = ((0x14C39F5, OPEN), (0x14C3A1B, WRITER_DROP), (0x14C3A57, OPEN_PANIC), (0x1533F26, ERROR_DROP_TWIN),
         (0x51FE0FD, LAZY), (0x51FE105, FLUSH), (0x51FE119, ERROR_DROP), (0x4E3D56C, RELEASE), (0x4E3D5DC, LINE),
         (0x4E3D616, LAZY), (0x4E3D61E, FLUSH), (0x4E3D632, ERROR_DROP))
WRITE_ZERO, WRITE_ZERO_TEXT, WRITE_ZERO_KIND = 0x63FD680, b"failed to write the buffered data", 0x17
OPEN_LOCATION, OPEN_TEMPLATE = 0x63F8E10, 0x4304A5
PINNED = (
    (0x14C3969, "483b47180f81c8000000", "cmp rax(0), [rdi+0x18]; jno 0x14c3a3b (reuse unless the word is i64::MIN)"),
    (0x14C3976, "48b800000000b60100004889442408", "OpenOptions custom_flags 0, mode 0o666 at rsp+8"),
    (0x14C3985, "c744241000000000" "66c74424140000" "c644241201" "c644241401",
     "bytes +8..+0xd zero, then append (+0xa) and create (+0xc) set"),
    (0x14C39FA, "837c242001744c", "result tag 1 (Err) branches to the panic path"),
    (0x14C3A05, "bf00400000", "allocate 0x4000"),
    (0x14C3A20, "48c74318004000004c897b2048c7432800000000c6433000896b34",
     "store cap 0x4000, buffer, len 0, panicked 0, fd"),
    (0x51FD0E1, "83bf580b000000" "0f84d7150000", "date word 0 at self+0xb58 (no block time) skips the whole drain"),
    (0x51FDEA0, "4c39bb98070000" "0f8471020000" "4883bb4808000000" "0f882d020000" "440fb6b3680b0000",
     "None recorder +0x798 skips its step; a negative mode word goes to the flag test; buffer mode reads the shift"),
    (0x51FE0E8, "4084ed74314c39bbe0070000742848" "8dbbe0070000", "flag test, then W = self+0x7e0 unless None"),
    (0x51FE10A, "4885c0740f", "an Err result goes to the drop 0x14c4d00"),
    (0x4E3D4E6, "31c0493b4648", "cmp rax(0), [r14+0x48] (the stream word)"),
    (0x4E3D5F6, "4180beaa00000000743748" "8b0581396a01" "0fb60084c074294c392b7424",
     "byte +0xaa, the byte behind slot 0x64e0f88, then the stream word gate the flush"),
    (0x51CF3DA, "807e2000740a" "488b35a11b3101" "c60601",
     "constructor: if argument byte +0x20 (disable-output-file-buffering) is set, store 1 through slot 0x64e0f88"),
    (0x51D01C8, "ff15ca0d3101" "488dbc2488020000" "488db42420060000" "ff15bc0d3101" "c684243203000001",
     "constructor: build the misc_events writer (slots 0x64e0f98, 0x64e0fa0) into rsp+0x288, then its +0xaa = 1"),
    (0x1546970, "c683aa00000000", "writer helper 0x1546700: +0xaa = 0, before the constructor's store"),
)
# The constructor's writer helpers: slot -> RELATIVE target.
CTOR_SLOTS = {0x64E0F98: WRITER_NEW, 0x64E0FA0: 0x1546000}

MIN, M64 = 1 << 63, (1 << 64) - 1
EINTR, EIO, ENOSPC, EACCES = ("err", 4), ("err", 5), ("err", 28), ("err", 13)
PATH, NEW_PATH = b"synthetic/data/20261217", b"synthetic/data/hourly/20261218/7"
FD, NEW_FD, PENDING = 0x2A, 0x2B, 23
W_AT, PATH_AT, BUF_AT = HEAP_BASE + 0x1000, HEAP_BASE + 0x3000, HEAP_BASE + 0x4000
ERRNO_AT, CELL_AT = HEAP_BASE + 0x800, HEAP_BASE + 0x900
CUSTOM_AT, DATA_AT, VTABLE_AT = HEAP_BASE + 0x9000, HEAP_BASE + 0x9100, HEAP_BASE + 0x9200
R_AT, TIME_AT, LINE_AT, NEW_PATH_AT = HEAP_BASE + 0xA000, HEAP_BASE + 0xB000, HEAP_BASE + 0xB100, HEAP_BASE + 0xB200
ARENA = HEAP_BASE + 0x100000
SELF, OURS = rv.SELF, rv.SELF + 0x798
VDROP = x.MARK_BASE + 0x10000
REGIONS = ((W_AT, 0x38, "W"), (PATH_AT, 0x40, "path"), (BUF_AT, 0x4000, "buf"), (ERRNO_AT, 4, "errno"),
           (CELL_AT, 8, "cell"), (CUSTOM_AT, 0x18, "custom"), (DATA_AT, 0x40, "data"), (R_AT, 0xB0, "R"),
           (TIME_AT, 12, "time"), (LINE_AT, 0x30, "line"), (NEW_PATH_AT, 0x40, "new_path"), (SELF, 0xB70, "self"))
TRACED = {LAZY: "lazy", FLUSH: "flush", ERROR_DROP: "error_drop", ERROR_DROP_TWIN: "error_drop_twin",
          OPEN_PANIC: "open_failed"}
# The drain's eight line writers (recorder offset, writer) and the date words of unit writer.
WRITERS = ((0x3B0, 0x4E3CF00), (0x478, 0x4E3AD40), (0x540, 0x4E3A3E0), (0x608, 0x4E3D0E0), (0x6D0, 0x4E398A0),
           (0x798, EVENTS_WRITER), (0x860, 0x4E3C3C0), (0x928, 0x4E39C60))
DATE_A, DATE_B = struct.unpack("<I", rv.CLOCK_A[:4])[0], rv.date_word(2026, 352)

LAZY_ROWS = (  # name, word at W+0x18, path length, open result, failing allocation sizes
    ("reuse_open", 0x4000, len(PATH), None, ()),
    ("reuse_cap0", 0, len(PATH), None, ()),
    ("reuse_min_plus_1", MIN + 1, len(PATH), None, ()),
    ("reuse_max", MIN - 1, len(PATH), None, ()),
    ("open_ok", MIN, len(PATH), ("ok", FD), ()),
    ("open_ok_empty_path", MIN, 0, ("ok", FD), ()),
    ("open_err", MIN, len(PATH), EACCES, ()),
    ("path_alloc_fails", MIN, len(PATH), ("ok", FD), (len(PATH),)),
    ("buffer_alloc_fails", MIN, len(PATH), ("ok", FD), (0x4000,)),
)
FLUSH_ROWS = (  # name, buffered length, write results (bytes or errno)
    ("empty", 0, ()),
    ("full", 100, (100,)),
    ("short_then_rest", 100, (40, 60)),
    ("short_short_rest", 100, (1, 1, 98)),
    ("eintr_then_full", 100, (EINTR, 100)),
    ("eintr_short_eintr_rest", 100, (EINTR, 50, EINTR, 50)),
    ("zero_first", 100, (0,)),
    ("short_then_zero", 100, (40, 0)),
    ("eio_first", 100, (EIO,)),
    ("short_then_enospc", 100, (30, ENOSPC)),
)
DROP_ROWS = (  # name, error word or None, custom payload (drop fn present, size, align)
    ("os", 5 << 32 | 2, None),
    ("simple", 0x17 << 32 | 3, None),
    ("simple_message", WRITE_ZERO, None),
    ("custom_16_8", None, (True, 16, 8)),
    ("custom_zst", None, (False, 0, 1)),
    ("custom_32_32", None, (True, 32, 32)),
    ("custom_4_8", None, (True, 4, 8)),
)
DRAIN_ROWS = (  # name, flag, block time, shift byte (self +0xb68), recorder word, mode, stream, write results, open
    ("flag0_pending", 0, rv.BLOCK_TIME, 0, 0x30, "empty", "pending", (), None),
    ("flag1_pending", 1, rv.BLOCK_TIME, 0, 0x30, "empty", "pending", (PENDING,), None),
    ("flag1_unopened", 1, rv.BLOCK_TIME, 0, 0x30, "empty", "unopened", (), ("ok", FD)),
    ("flag1_no_stream", 1, rv.BLOCK_TIME, 0, 0x30, "empty", "none", (), None),
    ("flag1_event_line_mode", 1, rv.BLOCK_TIME, 0, 0x30, "event_line", "pending", (PENDING,), None),
    ("flag1_block_line_mode", 1, rv.BLOCK_TIME, 0, 0x30, "block_line", "pending", (PENDING,), None),
    ("flag1_recorder_none", 1, rv.BLOCK_TIME, 0, MIN, "empty", "pending", (), None),
    ("flag1_no_block_time", 1, rv.NO_BLOCK_TIME, 0, 0x30, "empty", "pending", (), None),
    ("flag1_event_line_no_block_time", 1, rv.NO_BLOCK_TIME, 0, 0x30, "event_line", "pending", (), None),
    ("flag1_block_line_no_block_time", 1, rv.NO_BLOCK_TIME, 0, 0x30, "block_line", "pending", (), None),
    ("flag1_buffer_shift", 1, rv.BLOCK_TIME, 1, 0x30, "empty", "pending", (PENDING,), None),
    ("flag1_event_line_shift", 1, rv.BLOCK_TIME, 1, 0x30, "event_line", "pending", (PENDING,), None),
    ("flag1_eio", 1, rv.BLOCK_TIME, 0, 0x30, "empty", "pending", (EIO,), None),
    ("flag1_short_then_zero", 1, rv.BLOCK_TIME, 0, 0x30, "empty", "pending", (10, 0), None),
    ("flag1_open_err", 1, rv.BLOCK_TIME, 0, 0x30, "empty", "unopened", (), EACCES),
)
WRITER_ROWS = (  # name, stream, rotation (date, hour or None, path capacity), byte +0xaa, global byte, writes, open
    ("no_stream", "none", None, 0, 0, (), None),
    ("no_stream_rotation", "none", (DATE_B, None, 0x30), 0, 0, (), None),
    ("no_stream_rotation_cap0", "none", (DATE_B, None, 0), 0, 0, (), None),
    ("no_stream_both_flags", "none", None, 1, 1, (), None),
    ("same_bucket", "pending", None, 0, 0, (), None),
    ("rotation_daily", "pending", (DATE_B, None, 0x30), 0, 0, (), None),
    ("rotation_hourly", "pending", (DATE_B, 7, 0x30), 0, 0, (), None),
    ("local_flag_only", "pending", None, 1, 0, (), None),
    ("global_flag_only", "pending", None, 0, 1, (), None),
    ("both_flags", "pending", None, 1, 1, (PENDING,), None),
    ("both_flags_local_2", "pending", None, 2, 1, (PENDING,), None),
    ("both_flags_unopened", "unopened", None, 1, 1, (), ("ok", FD)),
    ("both_flags_eio", "pending", None, 1, 1, (EIO,), None),
    ("rotation_both_flags", "pending", (DATE_B, 7, 0x30), 1, 1, (), ("ok", NEW_FD)),
)
COLUMNS = ("unit", "scenario", "setup", "returned", "calls", "after")

# (name, unit, {address: byte}): each must change at least one row of its unit.
CONTROLS = (
    ("lazy_niche_jno_to_jo", "lazy", {0x14C396E: 0x80}),
    ("lazy_mode_0o644", "lazy", {0x14C397C: 0xA4}),
    ("lazy_append_off", "lazy", {0x14C3998: 0x00}),
    ("lazy_create_off", "lazy", {0x14C399D: 0x00}),
    ("lazy_err_tag_0", "lazy", {0x14C39FE: 0x00}),
    ("lazy_buffer_alloc_0x4001", "lazy", {0x14C3A06: 0x01}),
    ("lazy_capacity_0x2000", "lazy", {0x14C3A25: 0x20}),
    ("lazy_fd_at_0x30", "lazy", {0x14C3A3A: 0x30}),
    ("flush_zero_jne", "flush", {0x1533EC7: 0x75}),
    ("flush_panicked_0", "flush", {0x1533EDB: 0x00}),
    ("flush_os_tag_3", "flush", {0x1533F0B: 0x03}),
    ("flush_eintr_code_5", "flush", {0x1533F20: 0x05}),
    ("flush_remaining_at_0x18", "flush", {0x1533F78: 0x18}),
    ("drop_tag_mask_1", "drop", {0x14C4D0F: 0x01}),
    ("drop_align_threshold_0x21", "drop", {0x14C4D62: 0x21}),
    ("drop_box_size_0x10", "drop", {0x14C4D70: 0x10}),
    ("drain_flag_jne", "drain", {0x51FE0EB: 0x75}),
    ("drain_stream_word_0x7e8", "drain", {0x51FE0F0: 0xE8}),
    ("drain_receiver_0x7e8", "drain", {0x51FE0F9: 0xE8}),
    ("drain_error_test_jne", "drain", {0x51FE10D: 0x75}),
    ("drain_block_time_je_to_jne", "drain", {0x51FD0E9: 0x85}),
    ("drain_mode_js_to_jns", "drain", {0x51FDEB6: 0x89}),
    ("writer_stream_jno_to_jo", "writer", {0x4E3D4F1: 0x70}),
    ("writer_rotation_none_jne", "writer", {0x4E3D51F: 0x85}),
    ("writer_date_at_0x94", "writer", {0x4E3D5A0: 0x94}),
    ("writer_time_at_0x94", "writer", {0x4E3D5F2: 0x94}),
    ("writer_local_flag_jne", "writer", {0x4E3D5FE: 0x75}),
    ("writer_global_flag_jne", "writer", {0x4E3D60C: 0x75}),
    ("writer_stream_check_jne", "writer", {0x4E3D611: 0x75}),
)


class Failure(Exception):
    pass


class Diverged(Exception):
    pass


def mark(slot):
    return x.MARK_BASE + (slot & 0xFFF)


def opened_text(opened):
    return "-" if opened is None else "%s%d" % ("ok" if opened[0] == "ok" else "errno", opened[1])


def script_text(script):
    return ",".join("errno%d" % step[1] if isinstance(step, tuple) else str(step) for step in script) or "-"


def render(word):
    """An io::Result<()> word: 0 is Ok, otherwise the io::Error representation (tag in the low two bits)."""
    if word == 0:
        return "ok"
    if word == WRITE_ZERO:
        return "simple_message@%#x" % WRITE_ZERO
    tag = word & 3
    return {2: "os(%d)" % (word >> 32), 3: "simple(%#x)" % (word >> 32), 1: "custom@%#x" % (word - 1)}.get(
        tag, "message@%#x" % word)


class Traced(Machine):
    """Machine that logs each entry to an interpreted helper with its RDI."""

    def __init__(self, image_, patches, log):
        super().__init__(image_, patches)
        self.log, self.world = log, None

    def step(self, row):
        if row.va in TRACED:
            self.log.append("%s(%s)" % (TRACED[row.va], self.world.name(self.regs[RDI])))
        return super().step(row)


class World:
    """Recording stubs for the callees no unit interprets, and names for the harness addresses."""

    def __init__(self, image_, relative, patches, script=(), opened=None, fail=(), bufwriter=W_AT + 0x18):
        self.log = []
        self.m = m = Traced(image_, patches, self.log)
        m.world = self
        m.memory.reset()
        self.mem, self.image, self.relative = m.memory, image_, relative
        self.script, self.opened, self.fail, self.bufwriter = list(script), opened, set(fail), bufwriter
        self.arena, self.heap = ARENA, []
        for slot, (kind, _) in SLOTS.items():
            self.mem.statics[slot] = relative[slot] if kind == "RELATIVE" else mark(slot)
        m.real = frozenset(TRACED)
        m.slots.update({relative[ALLOC_SLOT]: self.alloc, relative[DEALLOC_SLOT]: self.dealloc,
                        relative[OOM_SLOT]: self.oom, relative[INDEX_SLOT]: self.index_fail,
                        relative[PANIC_SLOT]: self.panic, mark(MEMCPY_SLOT): self.memcpy,
                        mark(MEMMOVE_SLOT): self.memmove, mark(WRITE_SLOT): self.write,
                        mark(ERRNO_SLOT): self.errno, mark(CLOSE_SLOT): self.close})
        m.calls.update({OPEN: self.open, WRITER_DROP: self.writer_drop})

    def name(self, addr):
        for base, size, text in REGIONS + tuple(self.heap):
            if base <= addr < base + size:
                return text if addr == base else "%s+%#x" % (text, addr - base)
        if x.STACK_TOP - x.STACK_SIZE <= addr < x.STACK_TOP:
            return "stack"
        return "%#x" % addr

    def run(self, entry, args):
        try:
            return self.m.run(entry, args)
        except Diverged as error:
            self.log.append(str(error))
            return None

    def alloc(self, m):
        size = m.regs[RDI]
        if size in self.fail:
            self.log.append("alloc(%#x)->null" % size)
            m.regs[RAX] = 0
            return
        at = self.arena
        self.arena += max(16, (size + 15) & ~15)
        self.heap.append((at, max(size, 1), "heap%d" % len(self.heap)))
        self.log.append("alloc(%#x)->%s" % (size, self.name(at)))
        m.regs[RAX] = at

    def dealloc(self, m):
        self.log.append("dealloc(%s,%#x,%d)" % (self.name(m.regs[RDI]), m.regs[RSI], m.regs[RDX] & 0xFFFFFFFF))

    def memcpy(self, m):
        dst, src, count = m.regs[RDI], m.regs[RSI], m.regs[RDX]
        self.mem.copy(dst, src, count)
        self.log.append("memcpy(%s,%s,%d)" % (self.name(dst), self.name(src), count))
        m.regs[RAX] = dst

    def memmove(self, m):
        dst, src, count = m.regs[RDI], m.regs[RSI], m.regs[RDX]
        self.mem.put_bytes(dst, self.mem.bytes_at(src, count))
        self.log.append("memmove(%s,%s,%d)" % (self.name(dst), self.name(src), count))
        m.regs[RAX] = dst

    def write(self, m):
        fd, at, count = m.regs[RDI] & 0xFFFFFFFF, m.regs[RSI], m.regs[RDX]
        panicked = self.mem.read(self.bufwriter + 0x18, 1)
        if not self.script:
            raise Halt("unscripted write")
        result = self.script.pop(0)
        if isinstance(result, tuple):
            self.mem.write(ERRNO_AT, 4, result[1])
            m.regs[RAX], shown = M64, "-1/errno%d" % result[1]
        else:
            if result > count:
                raise Halt("scripted write exceeds the request")
            m.regs[RAX], shown = result, "%d" % result
        self.log.append("write(fd=%d,%s,%d,panicked=%d)->%s" % (fd, self.name(at), count, panicked, shown))

    def errno(self, m):
        m.regs[RAX] = ERRNO_AT

    def close(self, m):
        self.log.append("close(%d)" % (m.regs[RDI] & 0xFFFFFFFF))

    def open(self, m):
        out, options, path = m.regs[RDI], m.regs[RSI], m.regs[RDX]
        cap, ptr, length = (self.mem.read(path + 8 * index, 8) for index in range(3))
        text = self.mem.bytes_at(ptr, length).decode() if length else ""
        self.log.append("open(options=%s,path=%s/cap%d/len%d/'%s')" % (
            self.mem.bytes_at(options, 14).hex(), self.name(ptr), cap, length, text))
        if self.opened is None:
            raise Halt("unexpected open")
        kind, value = self.opened
        if kind == "ok":
            self.mem.write(out, 4, 0)
            self.mem.write(out + 4, 4, value)
        else:
            self.mem.write(out, 4, 1)
            self.mem.write(out + 8, 8, value << 32 | 2)

    def writer_drop(self, m):
        self.log.append("drop_writer(%s,%#x)" % (self.name(m.regs[RDI]), self.mem.read(m.regs[RDI], 8)))

    def oom(self, m):
        raise Diverged("handle_alloc_error(align=%d,size=%#x)" % (m.regs[RDI], m.regs[RSI]))

    def index_fail(self, m):
        raise Diverged("slice_index_fail(%d,%d,%d)" % (m.regs[RDI], m.regs[RSI], m.regs[RDX]))

    def panic(self, m):
        args = m.regs[RSI]
        path = self.mem.read(self.mem.read(args, 8), 8)
        error = self.mem.read(self.mem.read(args + 0x10, 8), 8)
        where = "%s:%d:%d" % self.image.location(m.regs[RDX], self.relative)
        raise Diverged("panic(template=%s,[%s by %#x,%s by %#x],%s)" % (
            self.mem.bytes_at(m.regs[RDI], 6).hex(), self.name(path), self.mem.read(args + 8, 8), render(error),
            self.mem.read(args + 0x18, 8), where))


def put_stream(world, at, stream, path=PATH):
    """A 0x38-byte stream at `at`: path String at +0, Option<BufWriter<File>> at +0x18 (cap niche)."""
    mem = world.mem
    mem.put_bytes(at, b"\x77" * 0x38)
    mem.put_bytes(PATH_AT, path.ljust(0x40, b"\0"))
    mem.put_bytes(BUF_AT, bytes(range(0x80)))
    if stream == "none":
        mem.write(at, 8, MIN)
        return
    for index, value in enumerate((0x40, PATH_AT, len(path))):
        mem.write(at + 8 * index, 8, value)
    if stream == "unopened":
        mem.write(at + 0x18, 8, MIN)
        return
    length = PENDING if stream == "pending" else stream
    for index, value in enumerate((0x4000, BUF_AT, length)):
        mem.write(at + 0x18 + 8 * index, 8, value)
    mem.write(at + 0x30, 1, 0)
    mem.write(at + 0x34, 4, FD)


def show_stream(world, at):
    mem = world.mem
    if world.script:
        return "unused_writes=%d;" % len(world.script) + stream_text(world, at)
    return stream_text(world, at)


def stream_text(world, at):
    mem = world.mem
    if mem.read(at, 8) == MIN:
        return "stream=none"
    cap, ptr, length = (mem.read(at + 8 * index, 8) for index in range(3))
    text = "path=%s/cap%#x/len%d" % (world.name(ptr), cap, length)
    cap, ptr, length = (mem.read(at + 0x18 + 8 * index, 8) for index in range(3))
    if cap == MIN:
        return text + ";writer=none"
    head = mem.read(ptr, 1) if length else "-"
    return text + ";writer=cap%#x/%s/len%d/head%s/panicked%d/fd%#x" % (
        cap, world.name(ptr), length, head, mem.read(at + 0x30, 1), mem.read(at + 0x34, 4))


def lazy_row(image_, relative, row, patches=None):
    name, word, length, opened, fail = row
    world = World(image_, relative, patches, opened=opened, fail=fail)
    put_stream(world, W_AT, "unopened" if word == MIN else "pending")
    world.mem.write(W_AT + 0x10, 8, length)
    world.mem.write(W_AT + 0x18, 8, word)
    result = world.run(LAZY, {RDI: W_AT})
    return dict(unit="lazy", scenario=name, setup="word=%#x;path_len=%d;open=%s;fail=%s" % (
        word, length, opened_text(opened), ",".join("%#x" % size for size in fail) or "-"),
        returned="diverged" if result is None else world.name(result), calls=";".join(world.log),
        after=show_stream(world, W_AT))


def flush_row(image_, relative, row, patches=None):
    name, length, script = row
    world = World(image_, relative, patches, script=script)
    put_stream(world, W_AT, length)
    result = world.run(FLUSH, {RDI: W_AT + 0x18})
    return dict(unit="flush", scenario=name, setup="len=%d;writes=%s" % (length, script_text(script)),
        returned="diverged" if result is None else render(result), calls=";".join(world.log) or "none",
        after=show_stream(world, W_AT))


def drop_row(image_, relative, row, entry, patches=None):
    name, word, custom = row
    world = World(image_, relative, patches)
    mem = world.mem
    if custom:
        present, size, align = custom
        for index, value in enumerate((VDROP if present else 0, size, align)):
            mem.write(VTABLE_AT + 8 * index, 8, value)
        mem.write(CUSTOM_AT, 8, DATA_AT)
        mem.write(CUSTOM_AT + 8, 8, VTABLE_AT)
        mem.write(CUSTOM_AT + 0x10, 1, 0x28)
        word = CUSTOM_AT | 1
    mem.write(CELL_AT, 8, word)
    world.m.slots[VDROP] = lambda m: world.log.append("vtable_drop(%s)" % world.name(m.regs[RDI]))
    result = world.run(entry, {RDI: CELL_AT})
    calls = [call for call in world.log if not call.startswith("error_drop")]
    return dict(unit="drop", scenario=name, setup="%s;custom=%s" % (render(word), "-" if not custom else "drop%d/size%d/align%d" % custom),
                returned="diverged" if result is None else "ret", calls=";".join(calls) or "none",
                after="cell=%#x" % mem.read(CELL_AT, 8))


def drain_row(image_, relative, row, patches=None):
    name, flag, since, shift, word0, mode, stream, script, opened = row
    world = World(image_, relative, patches, script=script, opened=opened, bufwriter=OURS + 0x48 + 0x18)
    mem, m = world.mem, world.m
    for slot, value in rv.RELATIVE_SLOTS.items():
        mem.statics[slot] = value
    mem.put_bytes(SELF, bytes((0x40 + 3 * index) & 0xFF for index in range(0xB70)))
    for offset, _ in WRITERS:
        for field in (0, 0x48, 0xB0):
            mem.write(SELF + offset + field, 8, MIN)
    mem.write(SELF + 0x9F0, 8, MIN)
    mem.write(SELF, 8, 3)
    mem.write(SELF + 0xB50, 8, rv.BLOCK_NUMBER)
    mem.put_bytes(SELF + 0xB58, since)
    mem.write(SELF + 0xB68, 1, shift)
    mem.write(OURS, 8, word0)
    lanes = {"empty": (0, rv.DANGLING, 0), "event_line": (MIN,), "block_line": (MIN + 2,)}[mode]
    for index, value in enumerate(lanes):
        mem.write(OURS + 0xB0 + 8 * index, 8, value)
    put_stream(world, OURS + 0x48, stream)

    def line_writer(address):
        return lambda mm: world.log.append("line_writer(%#x,%s)" % (address, world.name(mm.regs[RDI])))

    def now(mm):
        mem.put_bytes(mm.regs[RDI], rv.CLOCK_B)
        world.log.append("clock")

    # A set shift byte sends a buffer-mode drain through the chrono helpers (0x51fdf29, 0x51fdf86, 0x51fdff4),
    # which run as target bytes, as in ../ledger-recorder-drain/.
    m.real = frozenset(TRACED) | {DRAIN, rv.SECONDS, rv.TIME_ADD, rv.DATE_ADD}
    m.calls.update({address: line_writer(address) for _, address in WRITERS})
    m.slots[rv.NOW] = now
    result = world.run(DRAIN, {RDI: SELF, RSI: 0x10, RDX: flag})
    return dict(unit="drain", scenario=name, setup="flag=%d;block_time=%s;shift=%d;recorder=%#x;mode=%s;stream=%s;writes=%s;open=%s" % (
        flag, "some" if since[:4] != b"\0\0\0\0" else "none", shift, word0, mode, stream, script_text(script),
        opened_text(opened)),
        returned="diverged" if result is None else "ret", calls=";".join(world.log),
        after=show_stream(world, OURS + 0x48))


def prepared(cap, ptr, length):
    """The 0x50 bytes the prepare stub returns: the moved path, no writer yet, a 60 s gate and no timestamp."""
    return struct.pack("<10Q", cap, ptr, length, MIN, 0x6161616161616161, 0x6262626262626262, 0x6363636363636363,
                       60, 0, 0)


def writer_row(image_, relative, row, patches=None):
    name, stream, rotation, local, extra, script, opened = row
    world = World(image_, relative, patches, script=script, opened=opened, bufwriter=R_AT + 0x48 + 0x18)
    mem, m = world.mem, world.m
    mem.put_bytes(R_AT, bytes((0x10 + 5 * index) & 0xFF for index in range(0xB0)))
    put_stream(world, R_AT + 0x48, stream)
    mem.write(R_AT + 0x98, 4, DATE_A)
    mem.put_bytes(R_AT + 0x9C, rv.CLOCK_A)
    mem.write(R_AT + 0xA8, 2, 0)
    mem.write(R_AT + 0xAA, 1, local)
    mem.put_bytes(TIME_AT, rv.CLOCK_B)
    mem.put_bytes(NEW_PATH_AT, NEW_PATH.ljust(0x40, b"\0"))
    mem.statics[EXTRA_BYTE] = extra
    gate = mem.bytes_at(R_AT + 0x80, 0x18)

    def stamp(at):
        data = mem.bytes_at(at, 12)
        return "B" if data == rv.CLOCK_B else "A" if data == rv.CLOCK_A else data.hex()

    def rotate(mm):
        out = mm.regs[RDI]
        world.log.append("rotation(%s,time=%s)" % (world.name(mm.regs[RSI]), stamp(mm.regs[RDX])))
        if rotation is None:
            mem.write(out + 8, 8, MIN)
            return
        date, hour, cap = rotation
        mem.write(out, 4, date)
        mem.write(out + 4, 1, int(hour is not None))
        mem.write(out + 5, 1, hour or 0)
        for index, value in enumerate((cap, NEW_PATH_AT, len(NEW_PATH)) if cap else (0, 1, 0)):
            mem.write(out + 8 + 8 * index, 8, value)

    def prepare(mm):
        cap, ptr, length = (mem.read(mm.regs[RSI] + 8 * index, 8) for index in range(3))
        world.log.append("prepare(%s/cap%#x/len%d)" % (world.name(ptr), cap, length))
        mem.put_bytes(mm.regs[RDI], prepared(cap, ptr, length))

    def release(mm):
        world.log.append("release(%s,%#x)" % (world.name(mm.regs[RDI]), mem.read(mm.regs[RDI], 8)))

    def line(mm):
        world.log.append("line(%s,time=%s,%s)" % (world.name(mm.regs[RDI]), stamp(mm.regs[RSI]),
                                                  world.name(mm.regs[RDX])))

    m.slots.update({relative[ROTATION_SLOT]: rotate, relative[PREPARE_SLOT]: prepare})
    m.calls.update({RELEASE: release, LINE: line})
    result = world.run(EVENTS_WRITER, {RDI: R_AT, RSI: TIME_AT, RDX: LINE_AT})
    words = mem.bytes_at(R_AT + 0x48, 0x50)
    origin = ("prepared" if words[0x38:] == prepared(0, 0, 0)[0x38:] else
              "old" if mem.bytes_at(R_AT + 0x80, 0x18) == gate else "changed")
    after = "%s;gate=%s;date=%s;last_time=%s;hour=%d/%d;flag=%d" % (
        show_stream(world, R_AT + 0x48), origin,
        {DATE_A: "A", DATE_B: "B"}.get(mem.read(R_AT + 0x98, 4), "%#x" % mem.read(R_AT + 0x98, 4)),
        stamp(R_AT + 0x9C), mem.read(R_AT + 0xA8, 1), mem.read(R_AT + 0xA9, 1), mem.read(R_AT + 0xAA, 1))
    return dict(unit="writer", scenario=name, setup="stream=%s;rotation=%s;local=%d;global=%d;writes=%s;open=%s" % (
        stream, "-" if rotation is None else "date%#x/hour%s/cap%#x" % rotation, local, extra, script_text(script),
        opened_text(opened)),
        returned="diverged" if result is None else "ret", calls=";".join(world.log), after=after)


UNITS = {
    "lazy": lambda image_, relative, patches: [lazy_row(image_, relative, row, patches) for row in LAZY_ROWS],
    "flush": lambda image_, relative, patches: [flush_row(image_, relative, row, patches) for row in FLUSH_ROWS],
    "drop": lambda image_, relative, patches: [drop_row(image_, relative, row, ERROR_DROP, patches) for row in DROP_ROWS],
    "drain": lambda image_, relative, patches: [drain_row(image_, relative, row, patches) for row in DRAIN_ROWS],
    "writer": lambda image_, relative, patches: [writer_row(image_, relative, row, patches) for row in WRITER_ROWS],
}


def unit_rows(image_, relative, unit, patches=None):
    try:
        return UNITS[unit](image_, relative, patches)
    except Halt as error:
        return [dict(unit=unit, scenario="halt", setup="-", returned="halt", calls=str(error), after="-")]


def derive(image_, relative):
    rows = [row for unit in UNITS for row in unit_rows(image_, relative, unit)]
    text = "\n".join(["\t".join(COLUMNS)] + ["\t".join(row[column] for column in COLUMNS) for row in rows]) + "\n"
    return text, rows


def raw(image_, va, count):
    return bytes(image_.blob[image_.offset(va):image_.offset(va) + count])


def dynamic_symbol(image_, index):
    dynsym, dynstr = image_.named[".dynsym"], image_.named[".dynstr"]
    start = dynstr["offset"] + struct.unpack_from("<I", image_.blob, dynsym["offset"] + 24 * index)[0]
    return bytes(image_.blob[start:image_.blob.index(b"\0", start)]).decode()


def drain_sync_sites(image_):
    """Every call of the lazy writer in the drain: its receiver and the two calls that follow it."""
    rows = decode_range(image_, DRAIN, FDE_ENDS[DRAIN])
    sites = []
    for position, row in enumerate(rows):
        if row.op != "call" or row.target != LAZY:
            continue
        before = rows[position - 1]
        receiver = None
        if before.op == "lea" and before.a == ("r", RDI):
            _, base, index, _, disp, _ = before.b
            receiver = "rbx+%#x" % disp if index is None and base == 3 else None
        if before.op == "add" and before.a == ("r", RDI) and rows[position - 2].op == "lea":
            receiver = "rbx+rax+%#x" % before.b[1]
        after = [r.target for r in rows[position + 1:position + 8] if r.op == "call"]
        if receiver is None or after != [FLUSH, ERROR_DROP]:
            raise Failure("drain sync site %#x: %s %s" % (row.va, receiver, after))
        sites.append("%#x:%s" % (row.va, receiver))
    return sites


def flush_byte_references(image_):
    """Every rip-relative operand in .text that names the slot 0x64e0f88 or the byte 0x64ffe50 itself.

    numpy finds each offset whose 4 bytes, read as a displacement, resolve to either address for an instruction that
    ends 0, 1, 2 or 4 bytes after them. capstone then decodes each candidate's whole FDE linearly; a candidate counts
    only if it is the displacement of a rip-relative operand of the instruction that contains it. A load of the slot
    is classified by the instruction after it: a byte read through the loaded register, or a byte store."""
    import capstone
    import numpy as np

    text = image_.named[".text"]
    base, off, size = text["address"], text["offset"], text["size"]
    candidates, chunk = set(), 1 << 22
    for start in range(0, size - 3, chunk):
        count = min(chunk, size - 3 - start)
        raw = np.frombuffer(image_.blob, dtype=np.uint8, count=count + 3, offset=off + start).astype(np.int64)
        disp = raw[:count] | raw[1:count + 1] << 8 | raw[2:count + 2] << 16 | raw[3:count + 3] << 24
        disp -= (disp >= 1 << 31) * (1 << 32)
        resolved = np.arange(count, dtype=np.int64) + (base + start + 4) + disp
        for tail in (0, 1, 2, 4):
            for target in (EXTRA_SLOT, EXTRA_BYTE):
                candidates.update(base + start + int(i) for i in np.nonzero(resolved + tail == target)[0])
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    functions, reads, stores, other = {}, [], [], []
    for at in sorted(candidates):
        start, end = image_.fde(at)
        if start not in functions:
            rows = list(md.disasm(bytes(image_.blob[image_.offset(start):image_.offset(end)]), start))
            if not rows or rows[-1].address + rows[-1].size != end:
                raise Failure("capstone does not decode the FDE of %#x to its end" % start)
            functions[start] = rows
        rows = functions[start]
        index = next(i for i, row in enumerate(rows) if row.address <= at < row.address + row.size)
        row = rows[index]
        if "rip" not in row.op_str or row.address + row.disp_offset != at:
            other.append("%#x: displacement bytes inside %s %s" % (at, row.mnemonic, row.op_str))
            continue
        target = row.address + row.size + struct.unpack_from("<i", image_.blob, image_.offset(at))[0]
        if target != EXTRA_SLOT:
            other.append("%#x: %s %s names %#x" % (row.address, row.mnemonic, row.op_str, target))
            if target == EXTRA_BYTE:
                raise Failure("%#x names 0x64ffe50 directly" % row.address)
            continue
        loaded = row.operands[0]
        nxt = rows[index + 1]
        if row.mnemonic != "mov" or loaded.type != capstone.x86.X86_OP_REG or loaded.size != 8:
            raise Failure("%#x uses slot 0x64e0f88 other than as a pointer load" % row.address)
        memory = [op for op in nxt.operands if op.type == capstone.x86.X86_OP_MEM]
        through = len(memory) == 1 and memory[0].mem.base == loaded.reg and memory[0].mem.disp == 0 \
            and memory[0].mem.index == 0 and memory[0].size == 1
        if through and nxt.mnemonic == "movzx" and nxt.operands[1].type == capstone.x86.X86_OP_MEM:
            reads.append(row.address)
        elif through and nxt.mnemonic == "mov" and nxt.operands[0].type == capstone.x86.X86_OP_MEM:
            stores.append("%#x: %s %s" % (nxt.address, nxt.mnemonic, nxt.op_str))
        else:
            raise Failure("%#x: slot 0x64e0f88 loaded, then %s %s" % (row.address, nxt.mnemonic, nxt.op_str))
    return dict(candidates=len(candidates), slot_loads=len(reads) + len(stores), byte_reads=len(reads),
                byte_stores=stores, functions=len(functions), not_these_addresses=other)


def byte_stores_at_0xaa(image_, start):
    """Instructions of the FDE at start whose memory destination covers displacement 0xaa from a register other
    than rsp (decoded by capstone; compares and tests write nothing)."""
    import capstone

    end = FDE_ENDS[start]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    rows = list(md.disasm(bytes(image_.blob[image_.offset(start):image_.offset(end)]), start))
    if not rows or rows[-1].address + rows[-1].size != end:
        raise Failure("capstone does not decode %#x to its end" % start)
    found = []
    for row in rows:
        if not row.operands or row.mnemonic in ("cmp", "test") or row.operands[0].type != capstone.x86.X86_OP_MEM:
            continue
        operand = row.operands[0]
        if operand.mem.base != capstone.x86.X86_REG_RSP and operand.mem.disp <= 0xAA < operand.mem.disp + operand.size:
            found.append("%#x: %s %s" % (row.address, row.mnemonic, row.op_str))
    return found


def check_static(image_, relative):
    facts = {}
    for start, end in FDE_ENDS.items():
        if image_.exact_fde(start) != (start, end):
            raise Failure("FDE of %#x" % start)
    for start in (EVENTS_WRITER,) + SIBLINGS:
        if FDE_ENDS[start] - start != 0x1DD:
            raise Failure("%#x is not 477 bytes" % start)
    relocations = {slot: (kind, addend, symbol) for slot, kind, addend, symbol in image_.relocations()}
    for slot, (kind, value) in SLOTS.items():
        got = relocations.get(slot)
        if kind == "RELATIVE" and got[:2] != (8, value):
            raise Failure("slot %#x: %s" % (slot, got))
        if kind == "GLOB_DAT" and (got[0] != 6 or dynamic_symbol(image_, got[2]) != value):
            raise Failure("slot %#x: %s" % (slot, got))
    facts["slots"] = {"%#x" % slot: "%s %s" % (kind, value if isinstance(value, str) else "%#x" % value)
                      for slot, (kind, value) in SLOTS.items()}
    for site, target in CALLS:
        data = raw(image_, site, 5)
        if data[0] != 0xE8 or site + 5 + struct.unpack_from("<i", data, 1)[0] != target:
            raise Failure("%#x is not a call to %#x" % (site, target))
    facts["calls"] = ["%#x->%#x" % pair for pair in CALLS]
    for va, text, meaning in PINNED:
        if raw(image_, va, len(text) // 2).hex() != text:
            raise Failure("bytes at %#x (%s)" % (va, meaning))
    facts["pinned"] = {"%#x" % va: meaning for va, _, meaning in PINNED}
    message = relocations.get(WRITE_ZERO)
    length, kind = struct.unpack_from("<QB", raw(image_, WRITE_ZERO + 8, 9))
    if message[0] != 8 or raw(image_, message[1], length) != WRITE_ZERO_TEXT or kind != WRITE_ZERO_KIND:
        raise Failure("the static error at %#x" % WRITE_ZERO)
    facts["write_zero"] = dict(at="%#x" % WRITE_ZERO, message=WRITE_ZERO_TEXT.decode(), text_at="%#x" % message[1],
                               kind="%#x" % kind)
    location = image_.location(OPEN_LOCATION, relative)
    if location != ("base/src/liner.rs", 75, 29) or raw(image_, OPEN_TEMPLATE, 6).hex() != "c0023a20c000":
        raise Failure("the open panic location or template: %s" % (location,))
    facts["open_panic"] = dict(location="%s:%d:%d" % location, template="%#x: c0023a20c000" % OPEN_TEMPLATE)
    facts["drain_sync_sites"] = drain_sync_sites(image_)
    # Who sets the two bytes that gate 0x4e3d4a0's sync. 0x64ffe50 is zero-initialised .bss, only the RELATIVE
    # slot 0x64e0f88 names it, and the constructor's store at 0x51cf3e7 is the only store through that slot.
    bss = image_.named[".bss"]
    naming = sorted("%#x" % slot for slot, kind, addend, _ in image_.relocations() if addend == EXTRA_BYTE)
    if bss["type"] != 8 or not bss["address"] <= EXTRA_BYTE < bss["address"] + bss["size"] or naming != ["0x64e0f88"]:
        raise Failure("0x64ffe50 is not .bss named only by slot 0x64e0f88: %s" % naming)
    for slot, target in CTOR_SLOTS.items():
        if relocations.get(slot)[:2] != (8, target):
            raise Failure("slot %#x: %s" % (slot, relocations.get(slot)))
    if 0x51CF3E7 + struct.unpack_from("<i", raw(image_, 0x51CF3E3, 4))[0] != EXTRA_SLOT:
        raise Failure("0x51cf3e0 does not load slot 0x64e0f88")
    for site, slot in ((0x51D01C8, 0x64E0F98), (0x51D01DE, 0x64E0FA0)):
        if site + 6 + struct.unpack_from("<i", raw(image_, site + 2, 4))[0] != slot:
            raise Failure("%#x does not call through slot %#x" % (site, slot))
    references = flush_byte_references(image_)
    if references["byte_stores"] != ["0x51cf3e7: mov byte ptr [rsi], 1"] or references["byte_reads"] != 100:
        raise Failure("users of 0x64ffe50: %s" % references)
    facts["flush_byte"] = dict(section=".bss (NOBITS)", relocations=naming, **references)
    facts["byte_0xaa_stores"] = {"%#x" % start: byte_stores_at_0xaa(image_, start)
                                 for start in (WRITER_NEW, ROTATION, EVENTS_WRITER)}
    if facts["byte_0xaa_stores"] != {"0x1546700": ["0x1546970: mov byte ptr [rbx + 0xaa], 0"], "0x1546570": [],
                                     "0x4e3d4a0": []}:
        raise Failure("stores to +0xaa: %s" % facts["byte_0xaa_stores"])
    # The three 477-byte line writers decode to one instruction sequence. Branch targets are compared as offsets
    # from the function start and RIP-relative operands as absolute addresses; only the line call differs.
    def shape(row, start):
        local = row.target is not None and row.op != "call"
        return (row.op, row.size, row.a, row.b, row.cc, row.width, row.target - start if local else row.target)

    base = decode_range(image_, EVENTS_WRITER, FDE_ENDS[EVENTS_WRITER])
    facts["siblings"] = {}
    for start in SIBLINGS:
        other = decode_range(image_, start, FDE_ENDS[start])
        if len(base) != len(other):
            raise Failure("%#x differs in length from %#x" % (start, EVENTS_WRITER))
        differ = ["+%#x: %s %s / %s" % (mine.va - EVENTS_WRITER, mine.op, "%#x" % mine.target if mine.target else mine.data.hex(),
                                         "%#x" % theirs.target if theirs.target else theirs.data.hex())
                  for mine, theirs in zip(base, other) if shape(mine, EVENTS_WRITER) != shape(theirs, start)]
        if differ != ["+0x13c: call %#x / %#x" % (LINE, {0x4E3D2C0: 0x50E6E50, 0x4E3B880: 0x50E3C30}[start])]:
            raise Failure("%#x differs from %#x at %s" % (start, EVENTS_WRITER, differ))
        facts["siblings"]["%#x" % start] = dict(instructions=len(other), differ=differ)
    for name, unit, patches in CONTROLS:
        for va in patches:
            if not any(start <= va < end for start, end in FDE_ENDS.items()):
                raise Failure("control %s outside the pinned functions" % name)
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
        halted = [row for row in rows if row["returned"] == "halt" or "unused_writes" in row["after"]]
        if halted:
            raise Failure("baseline halted or left scripted writes unused: %s" % halted[0])
        twin = [drop_row(image_, relative, row, ERROR_DROP_TWIN) for row in DROP_ROWS]
        mine = [row for row in rows if row["unit"] == "drop"]
        if [(r["calls"], r["after"]) for r in twin] != [(r["calls"], r["after"]) for r in mine]:
            raise Failure("0x1538380 differs from 0x14c4d00")
        controls = []
        for name, unit, patches in CONTROLS:
            before = [row for row in rows if row["unit"] == unit]
            after = unit_rows(image_, relative, unit, patches)
            changed = sum(1 for a, b in zip(before, after) if a != b) + abs(len(before) - len(after))
            if not changed:
                raise Failure("control %s left the %s rows unchanged" % (name, unit))
            controls.append(dict(name=name, unit=unit, rows_changed=changed, patches={
                "%#x" % va: "%#04x->%#04x" % (image_.blob[image_.offset(va)], value) for va, value in patches.items()}))
            print("control %-28s %s: %d %s rows changed" % (name, controls[-1]["patches"], changed, unit))
    finally:
        x.decode = rv.SHARED_DECODE
    counts = {unit: sum(1 for row in rows if row["unit"] == unit) for unit in UNITS}
    record = dict(target=SHA256, facts=facts, rows=counts, controls=controls)
    record_text = json.dumps(record, indent=1, sort_keys=True) + "\n"
    if args.write:
        ORACLE.write_text(text)
        RECORDS.write_text(record_text)
    elif ORACLE.read_text() != text or RECORDS.read_text() != record_text:
        raise Failure("oracle.tsv or records.json differs from the derived files")
    print("target %s" % SHA256)
    for row in rows:
        print("%-6s %-24s %-8s %s | %s" % (row["unit"], row["scenario"], row["returned"], row["calls"][:150],
                                          row["after"][:110]))
    print("rows %s; twin 0x1538380 agrees on %d drop rows; controls detected %d/%d" % (
        counts, len(twin), len(controls), len(CONTROLS)))
    print("oracle.tsv %s" % ("written" if args.write else "matches"))
    print("PASS")


if __name__ == "__main__":
    try:
        main()
    except Failure as error:
        print("FAIL:", error)
        sys.exit(1)
