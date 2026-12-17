#!/usr/bin/env python3
"""RE-005 (#3917): node #115 puts the drain state S behind the write lock of the fast_abci_engine Arc.

Interprets 0x5a6bfb0 from 0x5a6c0af (the 0x4e38-byte box from 0x548ce30 in RAX) to 0x5a6c684 (both runners in
RAX/RDX) with tools/x86_115.py. The runner builder 0x567bd50 and the two transforms 0x567bc40 and 0x567bb70 run as
target code; their leaf callees and the other callees of the window are recording stubs. Rows vary the global byte
read through GOT slot 0x64e5bf8 and the EDX flag of 0x5a6bfb0. Checks where S, its box word and the lock word end
up, FDE extents, slots, call censuses and pinned bytes, and that byte patches change the rows.
Writes nothing unless --write is given. The node binary is read as bytes and never executed.
"""
import argparse
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (HEAP_BASE, RAX, RBP, RBX, RCX, RDI, RDX, RSI, R8, R9, R13, R14, R15, RSP, STACK_TOP,  # noqa: E402
                     Halt, Machine, load_image)

ENTRY, STOP = 0x5A6C0AF, 0x5A6C684            # after `call 0x548ce30` .. `add rsp, 0x6468`
BUILD, WITH_TRACKING, OBSERVED = 0x567BD50, 0x567BC40, 0x567BB70
BUILD_DONE, TRACKING_DONE, OBSERVED_DONE = 0x567C170, 0x567BD00, 0x567BBD7   # `mov rax, r13|r14` before each epilogue
MEMCPY_SLOT, MEMCPY_MARK = 0x64DF508, 0x7700000508   # GLOB_DAT memcpy, no file target
FLAG_SLOT, FLAG_BYTE = 0x64E5BF8, 0x64FDC1C
SLOTS = {0x64DF480: 0x6355830, 0x64DF4A0: 0x635DE30, 0x64E80E8: 0x38C6590, 0x64E1078: 0x154C700,
         0x64E5C00: 0x47721F0, 0x64EB1B0: 0x4771DC0, 0x64EB1C0: 0x4784750, 0x64E6EB0: 0x5A8C0F0,
         0x64E0F98: 0x1546700, 0x64E0FA0: 0x1546000, 0x64E1020: 0x1548BB0, 0x64EBC98: 0x5649680,
         FLAG_SLOT: FLAG_BYTE, 0x64E7440: 0x5A6BFB0}
MALLOC, DEALLOC = 0x6355830, 0x635DE30
FDE_ENDS = {0x5A6BFB0: 0x5A6C8EC, BUILD: 0x567C252, WITH_TRACKING: 0x567BD43, OBSERVED: 0x567BC40,
            0x4FCB590: 0x4FCBE58, 0x4771DC0: 0x4771F65, 0x4784750: 0x4784978, 0x47721F0: 0x4772528}
CALLERS = {BUILD: [0x5A6C21C], WITH_TRACKING: [0x5A6C25D], OBSERVED: [0x5A6C29E], 0x5A08720: [0x5A077E1, 0x5A6C16A],
           0x4F1B280: [0x5A6C364]}
NAMES = {0x4519A0: b"fast_abci_engine", 0x93AFB9: b"fast_height", 0x93AFC4: b"node_slow_abci_engine"}

PINNED = [
    # 0x5a6bfb0 builds S at rsp+0x1240: 0x450 bytes from 0x38c6590, then the box at +0x450.
    (0x5A6C0AF, "4989c6", "mov r14, rax"),
    (0x5A6C10A, "4c89b42490160000", "mov [rsp+0x1690], r14"),
    (0x5A6C11A, "4c89a42498160000", "mov [rsp+0x1698], r12"),
    (0x5A6C132, "ba50040000", "mov edx, 0x450"),
    (0x5A6C140, "48c78424a01600001a40f600", "mov qword [rsp+0x16a0], 0xf6401a"),
    (0x5A6C1BC, "4c8db424b0020000", "lea r14, [rsp+0x2b0]"),
    (0x5A6C1CC, "ba70040000", "mov edx, 0x470"),
    (0x5A6C1F5, "488d15a4579efa", "lea rdx, [0x4519a0]"),
    (0x5A6C214, "b910000000", "mov ecx, 0x10"),
    (0x5A6C21C, "e82ffbc0ff", "call 0x567bd50"),
    (0x5A6C25D, "e8def9c0ff", "call 0x567bc40"),
    (0x5A6C29E, "e8cdf8c0ff", "call 0x567bb70"),
    (0x5A6C2BE, "48c784244012000001000000", "mov qword [rsp+0x1240], 1"),
    (0x5A6C2CA, "48c784244812000001000000", "mov qword [rsp+0x1248], 1"),
    (0x5A6C2DE, "ba280b0000", "mov edx, 0xb28"),
    (0x5A6C2EC, "bf380b0000", "mov edi, 0xb38"),
    (0x5A6C31E, "498d7610", "lea rsi, [r14+0x10]"),
    (0x5A6C67E, "4c89f0", "mov rax, r14"),
    (0x5A6C681, "4c89fa", "mov rdx, r15"),
    # 0x567bd50: S copied behind a zero word, then those 0x478 bytes to +0x6a8 of the result.
    (0x567BD70, "48c784242006000000000000", "mov qword [rsp+0x620], 0"),
    (0x567BD7C, "488dbc2428060000", "lea rdi, [rsp+0x628]"),
    (0x567BD84, "ba70040000", "mov edx, 0x470"),
    (0x567C0C7, "498dbda8060000", "lea rdi, [r13+0x6a8]"),
    (0x567C0CE, "488db42420060000", "lea rsi, [rsp+0x620]"),
    (0x567C0DD, "ba78040000", "mov edx, 0x478"),
    (0x567C0FA, "410f9585200b0000", "setne byte [r13+0xb20]"),
    (0x567C165, "41c7852801000000ca9a3b", "mov dword [r13+0x128], 1000000000"),
    # 0x567bc40 and 0x567bb70 rewrite +0x28 (0x108 bytes) and +0x158 (0x2a8 bytes), then move all 0xb28 bytes.
    (0x567BC82, "4c8d7b28", "lea r15, [rbx+0x28]"),
    (0x567BCF2, "ba280b0000", "mov edx, 0xb28"),
    (0x567BB84, "4c8dbe58010000", "lea r15, [rsi+0x158]"),
    (0x567BBC9, "ba280b0000", "mov edx, 0xb28"),
    # 0x4fcb590 locks +0x6a8 of [rsi+0x20] and hands +0x6b0 on; it reads the byte at +0xb20.
    (0x4FCB5AC, "4c8b7620", "mov r14, [rsi+0x20]"),
    (0x4FCB5B0, "410fb686200b0000", "movzx eax, byte [r14+0xb20]"),
    (0x4FCB6AB, "f0490fb18ea8060000", "lock cmpxchg [r14+0x6a8], rcx"),
    (0x4FCB77C, "498d86b0060000", "lea rax, [r14+0x6b0]"),
]

BOX = HEAP_BASE + 0x300000
BOX_LEN = 0x4E38
CTX = HEAP_BASE + 0x310000
HEIGHT = 0x0000123400005678
CTX_WORD = 0x2828282828282828
HANDLE = 0x4848000000000048
FRAME_WORDS = 0x6470 // 8
FRAME_WORD = 0x5151000000000000
S_LEN, RUNNER_LEN, ARC_LEN, SLOW_ARC_LEN = 0x470, 0xB28, 0xB38, 0xB80

CONTROLS = [
    ("lock_word_1", {0x567BD78: 0x01}),
    ("s_copy_0x468", {0x567BD85: 0x68}),
    ("s_dest_0x6b0", {0x567C0CA: 0xB0}),
    ("s_move_0x470", {0x567C0DE: 0x70}),
    ("flag_setne_to_sete", {0x567C0FC: 0x94}),
    ("box_at_s_0x448", {0x5A6C10E: 0x88}),
    ("tracking_move_0xb20", {0x567BCF3: 0x20}),
    ("observed_field_0x150", {0x567BB87: 0x50}),
    ("arc_strong_2", {0x5A6C2C6: 0x02}),
    ("body_ptr_0x18", {0x5A6C321: 0x18}),
    ("return_slow_runner", {0x5A6C680: 0xF8}),
]
ROWS = [(flag, edx) for flag in (0, 1) for edx in (0, 1)]


class Reached(Exception):
    pass


def pattern(tag, size):
    return b"".join(struct.pack("<Q", (tag << 48) | index) for index in range((size + 7) // 8))[:size]


class Window(Machine):
    def __init__(self, image_, patches=None, stop=STOP):
        super().__init__(image_, patches)
        self.watch = {}
        self.stop = stop

    def step(self, row):
        if row.va == self.stop:
            raise Reached()
        hook = self.watch.get(row.va)
        if hook:
            hook(self)
        return super().step(row)


def run(image_, relative, flag, edx, patches=None):
    m = Window(image_, patches)
    mem = m.memory
    mem.reset()
    for slot, target in SLOTS.items():
        assert relative.get(slot) == target, hex(slot)
        mem.statics[slot] = target
    mem.statics[MEMCPY_SLOT] = MEMCPY_MARK
    mem.statics[FLAG_BYTE] = flag
    box = bytearray(b"\x5b" * BOX_LEN)
    struct.pack_into("<Q", box, 0x28, HEIGHT)
    mem.put_bytes(BOX, bytes(box))
    mem.put_bytes(CTX, struct.pack("<QQQQQQ", 0, 0, 0, 0, 0, CTX_WORD))
    heap = [HEAP_BASE + 0x1000]
    seen = dict(allocs=[], calls=[])

    def frame():
        return mem.read(m.regs[RSP] + 0, 8)

    def malloc(mm):
        size = mm.regs[RDI]
        at = heap[0]
        heap[0] = (at + size + 0x3F) & ~0x3F
        seen["allocs"].append((at, size))
        mm.regs[RAX] = at

    def memcpy(mm):
        mem.copy(mm.regs[RDI], mm.regs[RSI], mm.regs[RDX])
        mm.regs[RAX] = mm.regs[RDI]

    def writer(name, tag, size, note=None):
        def hook(mm):
            mem.put_bytes(mm.regs[RDI], pattern(tag, size))
            seen["calls"].append(name + (":" + note(mm) if note else ""))
        return hook

    def text(ptr, length):
        return mem.bytes_at(ptr, length).decode()

    def recorder(name, note=None):
        def hook(mm):
            seen["calls"].append(name + (":" + note(mm) if note else ""))
        return hook

    def layout_b(mm):
        seen["layout_b_box"] = mem.read(mm.regs[RSI] + 0x450, 8)
        seen["layout_b_rsi"] = mm.regs[RSI] - seen["rsp"]
        mem.write(mm.regs[RDI], 8, 1 << 63)

    def register(mm):
        arc = seen["allocs"][-1][0]
        name = struct.unpack("<QQQ", mem.bytes_at(mm.regs[RDX], 24))
        seen["register"] = "rdi=A+%#x rsi=A+%#x name=%s r8=%#x ecx=%d" % (
            mm.regs[RDI] - arc, mm.regs[RSI] - arc, text(name[1], name[2]), mm.regs[R8], mm.regs[RCX] & 0xFFFFFFFF)
        mm.regs[RAX] = HANDLE

    m.slots = {
        MEMCPY_MARK: memcpy, MALLOC: malloc, DEALLOC: recorder("dealloc"),
        0x38C6590: writer("0x38c6590", 0x5345, 0x450, lambda mm: "rsi[0]=%#x" % mem.read(mm.regs[RSI], 8)),
        0x154C700: writer("0x154c700", 0x4C4B, 0x28, lambda mm: "name=%s" % text(
            mem.read(mm.regs[RSI] + 8, 8), mem.read(mm.regs[RSI] + 16, 8))),
        0x47721F0: lambda mm: writer("0x47721f0", 0x5000 + (mm.regs[RCX] & 0xFF), 0x2A8, lambda m2: "name=%s,ecx=%d" % (
            text(m2.regs[RSI], m2.regs[RDX]), m2.regs[RCX] & 0xFF))(mm),
        0x4771DC0: writer("0x4771dc0", 0x5452, 0x108, lambda mm: "name=%s" % text(mm.regs[RSI], mm.regs[RDX])),
        0x4784750: writer("0x4784750", 0x5142, 0x2A8, lambda mm: "in=%#x" % mem.read(mm.regs[RSI], 8)),
        0x5A8C0F0: recorder("0x5a8c0f0"), 0x1546700: recorder("0x1546700"), 0x1546000: recorder("0x1546000"),
        0x1548BB0: recorder("0x1548bb0"),
        0x5649680: writer("0x5649680", 0x534C, 0xB70, lambda mm: "name=%s" % text(mm.regs[RDX], mm.regs[RCX])),
    }
    m.calls = {0x5A08720: layout_b, 0x4F1B280: register, 0x5A08F80: recorder("0x5a08f80")}
    m.real = frozenset((BUILD, WITH_TRACKING, OBSERVED))

    def at_build(mm):
        seen["s_in"] = mem.bytes_at(mm.regs[RSI], S_LEN)
        seen["s_rsi"] = mm.regs[RSI] - seen["rsp"]

    def snap(key, reg):
        def hook(mm):
            seen[key] = mem.bytes_at(mm.regs[reg], RUNNER_LEN)
        return hook

    m.watch = {BUILD: at_build, BUILD_DONE: snap("built", R13), TRACKING_DONE: snap("tracked", R14),
               OBSERVED_DONE: snap("observed", R14)}
    frame_words = tuple(FRAME_WORD + index for index in range(FRAME_WORDS))
    seen["rsp"] = STACK_TOP - 0x100 - 8 * (FRAME_WORDS + 1)
    try:
        m.run(ENTRY, {RAX: BOX, RBX: CTX, RBP: edx, R13: MEMCPY_MARK}, stack=frame_words)
        return dict(outcome="returned")
    except Reached:
        pass
    except Halt as error:
        if patches is None:
            raise
        return dict(outcome="halt:%s" % error)
    try:
        return summarize(mem, m.regs, seen)
    except (Halt, struct.error, KeyError, UnicodeDecodeError) as error:
        if patches is None:
            raise
        return dict(outcome="unsummarizable:%s" % type(error).__name__)


PARTS = (("0x154c700", 0x4C4B), ("0x47721f0(ecx=1)", 0x5001), ("0x47721f0(ecx=0)", 0x5000))


def replaced(before, after, lo, hi, new):
    """'rest-equal' when only [lo, hi) differs, then whether that range holds the stub output."""
    if len(before) != RUNNER_LEN or len(after) != RUNNER_LEN:
        return "-"
    rest = before[:lo] + before[hi:] == after[:lo] + after[hi:]
    return "%#x..%#x rest-equal=%s new=%s" % (lo, hi, rest, after[lo:hi] == new)


def summarize(mem, regs, seen):
    allocs = dict(seen["allocs"])
    arcs = [at for at, size in seen["allocs"] if size == ARC_LEN]
    slows = [at for at, size in seen["allocs"] if size == SLOW_ARC_LEN]
    s_in, built = seen.get("s_in", b""), seen.get("built", b"")
    row = dict(outcome="stop")
    row["s_rsi"] = "rsp+%#x" % seen.get("s_rsi", -1)
    row["s_tail"] = s_in[0x450:S_LEN].hex()
    row["layout_b"] = "rsi=rsp+%#x box=%#x" % (seen.get("layout_b_rsi", -1), seen.get("layout_b_box", 0))
    row["runner_word0"] = built[0:8].hex()
    row["runner_name"] = "cap=%d len=%d text=%s" % (
        struct.unpack_from("<Q", built, 0x10)[0], struct.unpack_from("<Q", built, 0x20)[0],
        mem.bytes_at(struct.unpack_from("<Q", built, 0x18)[0], 16).decode(errors="replace"))
    row["runner_nanos_0x128"] = "%d" % struct.unpack_from("<I", built, 0x128)[0]
    row["runner_lock_0x6a8"] = built[0x6A8:0x6B0].hex()
    row["runner_s_at"] = ",".join("%#x" % off for off in range(0, RUNNER_LEN - S_LEN + 1, 8)
                                  if built[off:off + S_LEN] == s_in) or "-"
    row["runner_flag_0xb20"] = built[0xB20:0xB21].hex()
    row["runner_parts"] = " ".join("%#x=%s" % (lo, ",".join(name for name, tag in PARTS if built[lo:hi] == pattern(
        tag, hi - lo)) or "-") for lo, hi in ((0x130, 0x158), (0x158, 0x400), (0x400, 0x6A8)))
    tracked, observed = seen.get("tracked", b""), seen.get("observed", b"")
    row["tracking_changes"] = replaced(built, tracked, 0x28, 0x130, pattern(0x5452, 0x108))
    row["observed_changes"] = replaced(tracked, observed, 0x158, 0x400, pattern(0x5142, 0x2A8))
    arc1 = struct.unpack_from("<Q", s_in, 0x458)[0] if s_in else 0
    row["s_arc_0x458"] = "%s strong=%d weak=%d value=%#x" % (
        "alloc0x18" if (arc1, 0x18) in seen["allocs"] else "%#x" % arc1, *struct.unpack("<QQQ", mem.bytes_at(arc1, 24)))
    arc = arcs[0] if len(arcs) == 1 else None
    body = mem.bytes_at(arc, ARC_LEN) if arc else b""
    row["arc_header"] = body[0:16].hex()
    row["arc_body_is_runner"] = str(body[16:] == seen.get("observed"))
    row["arc_lock_at"] = "A+%#x=%s" % (0x10 + 0x6A8, body[0x10 + 0x6A8:0x10 + 0x6B0].hex()) if body else "-"
    row["arc_s_at"] = ",".join("A+%#x" % off for off in range(0, ARC_LEN - S_LEN + 1, 8)
                               if body[off:off + S_LEN] == s_in) or "-"
    row["arc_box_at"] = ",".join("A+%#x" % off for off in range(0, ARC_LEN - 7, 8)
                                 if struct.unpack_from("<Q", body, off)[0] == BOX) or "-"
    row["register"] = seen.get("register", "-")
    row["returned"] = "rax=%s rdx=%s" % ("arc" if regs[RAX] == arc else "%#x" % regs[RAX],
                                         "slow" if len(slows) == 1 and regs[RDX] == slows[0] else "%#x" % regs[RDX])
    row["calls"] = ";".join(seen["calls"])
    row["allocs"] = ",".join("%#x" % size for _, size in seen["allocs"])
    row["_arc"] = body
    return row


def expected(flag, edx):
    """Independent statement of the claims for one row (not derived from the interpreter)."""
    s_tail = struct.pack("<QQQIBB", BOX, 0, 0xF6401A, 0, 0, 0)
    return dict(
        outcome="stop", s_rsi="rsp+0x2b0", layout_b="rsi=rsp+0x1240 box=%#x" % BOX,
        runner_word0="00" * 8, runner_name="cap=16 len=16 text=fast_abci_engine", runner_nanos_0x128="1000000000",
        runner_lock_0x6a8="00" * 8, runner_s_at="0x6b0", runner_flag_0xb20=bytes([flag != 0]).hex(),
        runner_parts="0x130=0x154c700 0x158=0x47721f0(ecx=1) 0x400=0x47721f0(ecx=0)",
        tracking_changes="0x28..0x130 rest-equal=True new=True", observed_changes="0x158..0x400 rest-equal=True new=True",
        s_arc_0x458="alloc0x18 strong=1 weak=1 value=%#x" % HEIGHT, arc_header=struct.pack("<QQ", 1, 1).hex(),
        arc_body_is_runner="True", arc_lock_at="A+0x6b8=" + "00" * 8, arc_s_at="A+0x6c0", arc_box_at="A+0xb10",
        register="rdi=A+0x140 rsi=A+0x10 name=fast_height r8=0x64b89e8 ecx=0", returned="rax=arc rdx=slow",
    ), s_tail


def check_row(row, flag, edx):
    want, s_tail = expected(flag, edx)
    bad = [key for key, value in want.items() if row.get(key) != value]
    # The S tail: box, the 24-byte Arc's slot (checked separately), 0xf6401a, dword 0, two zero bytes.
    tail = bytes.fromhex(row["s_tail"])
    words = struct.unpack_from("<QQQIBB", tail)
    if (words[0], words[2], words[3], words[4], words[5]) != (BOX, 0xF6401A, 0, 0, 0):
        bad.append("s_tail")
    return bad


def raw(image_, va, count):
    at = image_.offset(va)
    return bytes(image_.blob[at:at + count])


def e8_census(image_, targets):
    """Every e8 rel32 in .text whose destination is one of the targets (numpy)."""
    import numpy as np
    text = image_.named[".text"]
    d = np.frombuffer(image_.blob, dtype=np.uint8, count=text["size"], offset=text["offset"])
    idx = np.nonzero(d[:-4] == 0xE8)[0]
    disp = (d[idx + 1].astype(np.int64) | d[idx + 2].astype(np.int64) << 8 | d[idx + 3].astype(np.int64) << 16
            | d[idx + 4].astype(np.int64) << 24)
    disp = np.where(disp >= 1 << 31, disp - (1 << 32), disp)
    dest = text["address"] + idx + 5 + disp
    return {target: [text["address"] + int(i) for i in idx[dest == target]] for target in targets}


def static_checks(image_, relative):
    for start, end in FDE_ENDS.items():
        assert image_.exact_fde(start) == (start, end), hex(start)
    for slot, target in SLOTS.items():
        assert relative.get(slot) == target, hex(slot)
    memcpy = [(kind, addend) for slot, kind, addend, _ in image_.relocations() if slot == MEMCPY_SLOT]
    assert memcpy == [(6, 0)], memcpy
    for va, hexbytes, _ in PINNED:
        assert raw(image_, va, len(hexbytes) // 2).hex() == hexbytes, hex(va)
    census = e8_census(image_, CALLERS)
    for target, sites in CALLERS.items():
        assert census[target] == sites, (hex(target), [hex(x) for x in census[target]])
    for target in (BUILD, WITH_TRACKING, OBSERVED):
        assert target not in relative.values(), hex(target)
    for va, name in NAMES.items():
        assert raw(image_, va, len(name)) == name, hex(va)
    return dict(fde=len(FDE_ENDS), slots=len(SLOTS), pinned=len(PINNED), callers=len(CALLERS))


# ---- Run B: from the returned Arc to the S that 0x4fcb590 hands to 0x56186c0 -------------------------------------
A = HEAP_BASE + 0x340000          # the Arc of Run A row (flag 1, edx 0), its 0xb38 bytes placed here
STATE = HEAP_BASE + 0x350000      # rbx of the poller 0x2aeaef0
STATE_LEN = 0x2A20
CLOSURE = HEAP_BASE + 0x360000    # the 0x718-byte closure B1 builds, placed here for B2 and B3
ARGS = HEAP_BASE + 0x370000       # the 0x30-byte argument block B3 builds, placed here for B4 and B5
OUT = HEAP_BASE + 0x380000
WORD_9A8 = 0x9A89A89A89A89A80
SPAWN, CLIENT_SHIM, CLIENT_BODY, LOCKED, APPLY, NEXT = 0x15D63C0, 0x2A92960, 0x5A6E1E0, 0x4F122C0, 0x4FCB590, 0x56186C0
CLOCK_NOW, CLOCK_SINCE = 0x5C842E0, 0x5C84210
B_SLOTS = {0x64E1750: SPAWN, 0x64E71D0: CLIENT_BODY, 0x64471B8: CLIENT_SHIM, 0x64DF480: MALLOC,
           0x64DF6E8: 0x141E3A0, 0x64E0918: 0x64F06C0}
SLOW = HEAP_BASE + 0x390000       # stands for the 0xb80-byte slow runner Arc (RDX of 0x5a6bfb0)
ARCX = HEAP_BASE + 0x3A0000       # stands for the Arc in R15 that the poller clones at 0x2aec5f9
VTABLE = 0x64471A0                # drop 0x2a93c50, size 0x718, align 8, call 0x2a92960
B_CALLERS = {LOCKED: [0x5A6EA10], APPLY: [0x4F1234C, 0x4F12B02], CLIENT_SHIM: [], CLIENT_BODY: []}
B_PINNED = [
    (0x2AEC3EF, "ff154bb09f03", "call [0x64e7440]"),
    (0x2AEC3F5, "4989c6", "mov r14, rax"),
    (0x2AEC400, "4889942430010000", "mov [rsp+0x130], rdx"),
    (0x2AEC411, "4889542428", "mov [rsp+0x28], rdx"),
    (0x2AEC564, "4d89f4", "mov r12, r14"),
    (0x2AEC7FF, "4c89a424800a0000", "mov [rsp+0xa80], r12"),
    (0x2AEC807, "488b4c2428", "mov rcx, [rsp+0x28]"),
    (0x2AEC80C, "48898c24880a0000", "mov [rsp+0xa88], rcx"),
    (0x2AEC85C, "bab8060000", "mov edx, 0x6b8"),
    (0x2AECA48, "4c89a398010000", "mov [rbx+0x198], r12"),
    (0x2AECA4F, "488dbba0010000", "lea rdi, [rbx+0x1a0]"),
    (0x2AECA5E, "bab8060000", "mov edx, 0x6b8"),
    (0x2AEE269, "4c8bbb38080000", "mov r15, [rbx+0x838]"),
    (0x2AEE27A, "488db398010000", "lea rsi, [rbx+0x198]"),
    (0x2AEE2A6, "bac0060000", "mov edx, 0x6c0"),
    (0x2AEE30E, "488b83a8090000", "mov rax, [rbx+0x9a8]"),
    (0x2AEE315, "48898424e80a0000", "mov [rsp+0xae8], rax"),
    (0x2AEE31D, "bf18070000", "mov edi, 0x718"),
    (0x2AEE34A, "488d3d7878b1fd", "lea rdi, [0x605bc9]"),
    (0x2AEE351, "488d0d488e9503", "lea rcx, [0x64471a0]"),
    (0x2AEE360, "ff15ea339f03", "call [0x64e1750]"),
    (0x2A92967, "4889fb", "mov rbx, rdi"),
    (0x2A929AB, "4c8b8708070000", "mov r8, [rdi+0x708]"),
    (0x2A929BA, "ff151048a503", "call [0x64e71d0]"),
    (0x5A6E203, "4889fb", "mov rbx, rdi"),
    (0x5A6E27F, "48895c2428", "mov [rsp+0x28], rbx"),
    (0x5A6E72A, "4c8b742428", "mov r14, [rsp+0x28]"),
    (0x5A6E7A3, "4c8b742428", "mov r14, [rsp+0x28]"),
    (0x5A6E865, "4d89f7", "mov r15, r14"),
    (0x5A6E9AD, "498b9fa0060000", "mov rbx, [r15+0x6a0]"),
    (0x5A6E9B4, "4c8d7310", "lea r14, [rbx+0x10]"),
    (0x5A6E9E6, "4c89b424b0020000", "mov [rsp+0x2b0], r14"),
    (0x5A6E9FC, "488d942490020000", "lea rdx, [rsp+0x290]"),
    (0x5A6EA10, "e8ab384aff", "call 0x4f122c0"),
    (0x4F122D1, "4889d5", "mov rbp, rdx"),
    (0x4F122DF, "807e2000", "cmp byte [rsi+0x20], 0"),
    (0x4F12349, "4889ee", "mov rsi, rbp"),
    (0x4F1234C, "e83f920b00", "call 0x4fcb590"),
    (0x4F123B2, "48892c24", "mov [rsp], rbp"),
    (0x4F12AFE, "488b3424", "mov rsi, [rsp]"),
    (0x4F12B02, "e8898a0b00", "call 0x4fcb590"),
    (0x4FCB764, "66410f104500", "movupd xmm0, [r13]"),
    (0x4FCB783, "4889442470", "mov [rsp+0x70], rax"),
    (0x4FCB795, "e826cf6400", "call 0x56186c0"),
]
B_NAMES = {0x605BC9: b"node handle client blocks", 0x93B117: b"run_node_apply_abci_block"}
B_CONTROLS = [
    ("poller_r12_from_r15", {0x2AEC566: 0xFC}),
    ("poller_state_copy_0x690", {0x2AECA5F: 0x90}),
    ("closure_copy_0x6a0", {0x2AEE2A7: 0xA0}),
    ("shim_r8_from_0x700", {0x2A929AE: 0x00}),
    ("client_arc_from_0x6a8", {0x5A6E9B0: 0xA8}),
    ("client_body_0x18", {0x5A6E9B7: 0x18}),
    ("apply_runner_from_0x18", {0x4FCB5AF: 0x18}),
    ("apply_lock_0x6b0", {0x4FCB6B0: 0xB0}),
    ("apply_s_0x6b8", {0x4FCB77F: 0xB8}),
]


def b_machine(image_, relative, patches, stop, frame_len):
    m = Window(image_, patches, stop)
    mem = m.memory
    mem.reset()
    for slot, target in list(SLOTS.items()) + list(B_SLOTS.items()):
        mem.statics[slot] = relative[slot]
    mem.statics[MEMCPY_SLOT] = MEMCPY_MARK
    heap = [HEAP_BASE + 0x1000]
    allocs = []

    def malloc(mm):
        at = heap[0]
        heap[0] = (at + mm.regs[RDI] + 0x3F) & ~0x3F
        allocs.append((at, mm.regs[RDI]))
        mm.regs[RAX] = at

    def memcpy(mm):
        mem.copy(mm.regs[RDI], mm.regs[RSI], mm.regs[RDX])
        mm.regs[RAX] = mm.regs[RDI]

    m.slots = {MEMCPY_MARK: memcpy, MALLOC: malloc}
    words = frame_len // 8 + 2
    return m, mem, allocs, tuple(FRAME_WORD + i for i in range(words)), STACK_TOP - 0x100 - 8 * (words + 1)


def rel(value, base, name):
    return "%s+%#x" % (name, value - base) if base <= value < base + 0x10000 else "%#x" % value


def chain(image_, relative, arc_bytes, patches=None):
    out = {}
    try:
        # B0: the poller 0x2aeaef0 at 0x2aec3f5..0x2aeca8a keeps 0x5a6bfb0's RAX/RDX and moves them into its state.
        m, mem, allocs, frame, rsp = b_machine(image_, relative, patches, 0x2AECA8A, 0x46A8)
        mem.statics[0x64F06C0 + 0x50] = 0                   # [[0x64e0918]+0x50] == 0: no jne at 0x2aec46f
        mem.statics[0x64F01D8] = 0                          # Once state 0: no jne at 0x2aec83e
        mem.put_bytes(A, arc_bytes)
        state = bytearray(b"\x77" * STATE_LEN)
        state[0x2A1A] = 1                                   # skip the 0x26a1f70 branch at 0x2aec416
        mem.put_bytes(STATE, bytes(state))
        mem.put_bytes(SLOW, struct.pack("<QQ", 1, 1))
        mem.put_bytes(ARCX, struct.pack("<QQ", 1, 1))
        frame = list(frame)
        frame[0x10 // 8 - 1] = STATE                        # [rsp+0x10] = state (rbx reload at 0x2aec58a)
        frame[0x140 // 8 - 1] = 0                           # [rsp+0x140] = 0, stored at 0x2aec38f before the window
        for target in (0x2C7E4D0, 0x2502F40, 0x2AD4DC0, 0x2AD5020, 0x2ABD370):
            m.calls[target] = lambda mm: None
        m.slots[0x141E3A0] = lambda mm: None
        m.slots[0x1548BB0] = lambda mm: None
        try:
            m.run(0x2AEC3F5, {RAX: A, RDX: SLOW, 0xC: STATE, R15: ARCX, RBX: 0, RBP: 0x0505, R13: 0x1313},
                  stack=tuple(frame))
        except Reached:
            pass
        state = bytearray(mem.bytes_at(STATE, STATE_LEN))
        out["b0_store"] = "state+0x198=%#x +0x838=%s +0x840=%s" % (
            struct.unpack_from("<Q", state, 0x198)[0], rel(struct.unpack_from("<Q", state, 0x838)[0], A, "A"),
            rel(struct.unpack_from("<Q", state, 0x840)[0], SLOW, "slow"))
        # B1: the poller 0x2aeaef0 at 0x2aee269..0x2aee366 builds the closure from state +0x198 and spawns it.
        m, mem, allocs, frame, rsp = b_machine(image_, relative, patches, 0x2AEE366, 0x46A8)
        mem.put_bytes(A, arc_bytes)
        struct.pack_into("<Q", state, 0x9A8, WORD_9A8)
        mem.put_bytes(STATE, bytes(state))
        spawned = {}

        def spawn(mm):
            spawned.update(name=mem.bytes_at(mm.regs[RDI], mm.regs[RSI] & 0xFFFFFFFF), data=mm.regs[RDX],
                           vtable=mm.regs[RCX])
        m.slots[SPAWN] = spawn
        try:
            m.run(0x2AEE269, {RBX: STATE}, stack=frame)
        except Reached:
            pass
        data = spawned["data"]
        closure = mem.bytes_at(data, 0x718)
        out["b1_spawn"] = "name=%s vtable=%#x data=%s" % (spawned["name"].decode(), spawned["vtable"],
                                                          "alloc0x718" if (data, 0x718) in allocs else "%#x" % data)
        out["b1_closure"] = "prefix=state+0x198:%s +0x6a0=%s +0x708=%#x arc_strong=%d" % (
            closure[:0x6C0] == bytes(state[0x198:0x858]), rel(struct.unpack_from("<Q", closure, 0x6A0)[0], A, "A"),
            struct.unpack_from("<Q", closure, 0x708)[0], mem.read(A, 8))
        # B2: the closure's call 0x2a92960 (vtable +0x18) passes the closure itself to 0x5a6e1e0.
        m, mem, allocs, frame, rsp = b_machine(image_, relative, patches, None, 0x100)
        mem.put_bytes(CLOSURE, closure)
        got = {}

        def body(mm):
            got.update(rdi=mm.regs[RDI], r8=mm.regs[R8])
        m.slots[CLIENT_BODY] = body
        m.calls = {0x2AAEA40: lambda mm: None}
        m.run(CLIENT_SHIM, {RDI: CLOSURE})
        out["b2_shim"] = "rdi=%s r8=%#x" % (rel(got["rdi"], CLOSURE, "closure"), got["r8"])
        # B3: 0x5a6e1e0 at 0x5a6e9ad..0x5a6ea15 with r15 = the closure (census.py: the only reaching definition).
        m, mem, allocs, frame, rsp = b_machine(image_, relative, patches, 0x5A6EA15, 0xD58)
        mem.put_bytes(CLOSURE, closure)
        mem.put_bytes(A, arc_bytes)
        call = {}

        def locked(mm):
            name = struct.unpack("<QQQ", mem.bytes_at(mem.read(mm.regs[RDX] + 0x28, 8), 24))
            call.update(rdi=mm.regs[RDI], rsi=mm.regs[RSI], rdx=mm.regs[RDX], r8=mm.regs[R8],
                        args=mem.bytes_at(mm.regs[RDX], 0x30), name=mem.bytes_at(name[1], name[2]))
        m.calls = {LOCKED: locked}
        try:
            m.run(0x5A6E9AD, {R15: CLOSURE, RBP: rsp + 0x60, R13: rsp + 0x1B0, 0xC: 0x1212121212121212},
                  stack=frame)
        except Reached:
            pass
        args = call["args"]
        out["b3_locked_call"] = "rdi=rsp+%#x rsi=%s rdx=rsp+%#x args+0x20=%s name=%s r8=%#x" % (
            call["rdi"] - rsp, rel(call["rsi"], A, "A"), call["rdx"] - rsp,
            rel(struct.unpack_from("<Q", args, 0x20)[0], A, "A"), call["name"].decode(), call["r8"])
        # B4: 0x4f122c0 with the tracking byte [rsi+0x20] = 0 calls 0x4fcb590 with its own RSI = the caller's RDX.
        m, mem, allocs, frame, rsp = b_machine(image_, relative, patches, None, 0x100)
        mem.put_bytes(A, arc_bytes)
        mem.put_bytes(A + 0x140 + 0x20, b"\x00")
        mem.put_bytes(ARGS, args)
        applied = {}
        m.calls = {APPLY: lambda mm: applied.update(rdi=mm.regs[RDI], rsi=mm.regs[RSI])}
        m.run(LOCKED, {RDI: OUT, RSI: A + 0x140, RDX: ARGS, RCX: 0, R8: call["r8"]})
        out["b4_untracked"] = "apply rdi=%s rsi=%s" % (rel(applied["rdi"], OUT, "out"), rel(applied["rsi"], ARGS, "args"))
        # B5: 0x4fcb590 write-locks [rsi+0x20]+0x6a8 and hands +0x6b0 to 0x56186c0 in its closure +0x20.
        m, mem, allocs, frame, rsp = b_machine(image_, relative, patches, 0x4FCB79A, 0x100)
        mem.put_bytes(A, arc_bytes)
        mem.put_bytes(ARGS, args)
        handed = {}

        def now(mm):
            mm.regs[RAX], mm.regs[RDX] = 1000, 5
            mm.keep_rdx = True

        def since(mm):
            mem.put_bytes(mm.regs[RDI], struct.pack("<QQI", 1, 0, 0))

        def nxt(mm):
            s_ptr = mem.read(mm.regs[RSI] + 0x20, 8)
            handed.update(s=s_ptr, box=mem.read(s_ptr + 0x450, 8), head=mem.bytes_at(mm.regs[RSI], 0x20))
        m.calls = {CLOCK_NOW: now, CLOCK_SINCE: since, NEXT: nxt}
        try:
            m.run(APPLY, {RDI: OUT, RSI: ARGS}, stack=frame)
        except Reached:
            pass
        out["b5_apply"] = "lock A+0x6b8=%#x closure+0x20=%s [+0x450]=%s head=args[0:0x20]:%s" % (
            mem.read(A + 0x6B8, 8), rel(handed["s"], A, "A"), "box" if handed["box"] == BOX else "%#x" % handed["box"],
            handed["head"] == args[:0x20])
    except (Halt, KeyError, struct.error, UnicodeDecodeError) as error:
        if patches is None:
            raise
        out["halt"] = "%s:%s" % (type(error).__name__, error)
    return out


CHAIN_EXPECTED = {
    "b0_store": "state+0x198=0x0 +0x838=A+0x0 +0x840=slow+0x0",
    "b1_spawn": "name=node handle client blocks vtable=0x64471a0 data=alloc0x718",
    "b1_closure": "prefix=state+0x198:True +0x6a0=A+0x0 +0x708=%#x arc_strong=2" % WORD_9A8,
    "b2_shim": "rdi=closure+0x0 r8=%#x" % WORD_9A8,
    "b3_locked_call": "rdi=rsp+0x60 rsi=A+0x140 rdx=rsp+0x290 args+0x20=A+0x10 name=run_node_apply_abci_block "
                      "r8=0x64b8be0",
    "b4_untracked": "apply rdi=out+0x0 rsi=args+0x0",
    "b5_apply": "lock A+0x6b8=0x8 closure+0x20=A+0x6c0 [+0x450]=box head=args[0:0x20]:True",
}


def b_static(image_, relative):
    for va, hexbytes, _ in B_PINNED:
        assert raw(image_, va, len(hexbytes) // 2).hex() == hexbytes, hex(va)
    for va, name in B_NAMES.items():
        assert raw(image_, va, len(name)) == name, hex(va)
    vt = [struct.unpack_from("<Q", raw(image_, VTABLE + 8 * i, 8))[0] for i in range(4)]
    assert [relative.get(VTABLE), vt[1], vt[2], relative.get(VTABLE + 0x18)] == [0x2A93C50, 0x718, 8, CLIENT_SHIM], vt
    for slot, target in B_SLOTS.items():
        assert relative.get(slot) == target, hex(slot)
    assert sorted(s for s, t in relative.items() if t == CLIENT_SHIM) == [VTABLE + 0x18]
    assert sorted(s for s, t in relative.items() if t == CLIENT_BODY) == [0x64E71D0]
    census = e8_census(image_, B_CALLERS)
    for target, sites in B_CALLERS.items():
        assert census[target] == sites, (hex(target), [hex(x) for x in census[target]])
    return dict(pinned=len(B_PINNED), names=len(B_NAMES), vtable_words=4, callers=len(B_CALLERS))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image_ = load_image()
    relative = image_.relative()
    statics = static_checks(image_, relative)
    rows, arc_bytes = [], None
    for flag, edx in ROWS:
        row = run(image_, relative, flag, edx)
        bad = check_row(row, flag, edx)
        assert not bad, (flag, edx, bad, {k: row[k] for k in bad if k in row})
        body = row.pop("_arc")
        if (flag, edx) == (1, 0):
            arc_bytes = body
        rows.append(dict(flag=flag, edx=edx, **row))
    controls = {}
    for name, patch in CONTROLS:
        changed = 0
        for flag, edx in ROWS:
            row = run(image_, relative, flag, edx, patches=patch)
            row.pop("_arc", None)
            changed += bool(row.get("outcome") != "stop" or check_row(row, flag, edx))
        assert changed, "control %s changed no row" % name
        controls[name] = changed
    b_statics = b_static(image_, relative)
    links = chain(image_, relative, arc_bytes)
    assert links == CHAIN_EXPECTED, {k: (links.get(k), v) for k, v in CHAIN_EXPECTED.items() if links.get(k) != v}
    b_controls = {}
    for name, patch in B_CONTROLS:
        alt = chain(image_, relative, arc_bytes, patch)
        changed = sorted(k for k in set(links) | set(alt) if alt.get(k) != links.get(k))
        assert changed, "chain control %s changed nothing" % name
        b_controls[name] = changed
    record = dict(sha256=image_and_sha(), entry=hex(ENTRY), stop=hex(STOP), statics=statics, rows=rows,
                  controls=controls, chain=links, chain_statics=b_statics, chain_controls=b_controls)
    text = json.dumps(record, indent=1, sort_keys=True) + "\n"
    path = HERE / "records.json"
    if args.write:
        path.write_text(text)
    assert path.read_text() == text, "records.json drift"
    print("%d/%d rows match; %d/%d byte controls detected; %s" % (len(rows), len(ROWS), len(controls), len(CONTROLS),
                                                                    statics))
    for name, count in controls.items():
        print("  control %-22s %d/%d rows changed" % (name, count, len(ROWS)))
    print("chain: %d/%d links match; %d/%d chain controls detected; %s" % (
        len(links), len(CHAIN_EXPECTED), len(b_controls), len(B_CONTROLS), b_statics))
    for key, value in links.items():
        print("  %-15s %s" % (key, value))
    for name, keys in b_controls.items():
        print("  chain control %-24s changes %s" % (name, ",".join(keys)))


def image_and_sha():
    from x86_115 import SHA256
    return SHA256


if __name__ == "__main__":
    main()
