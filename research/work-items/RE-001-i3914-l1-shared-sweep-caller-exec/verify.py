"""RE-001 #3914: node #115 agent-sweep caller slice 0x2be3e9c..0x2be4149 executed on target bytes.

The node binary is never executed. tools/x86_115.py interprets the target's own instructions from the pinned ELF.
The slice lies inside the begin-block function 0x2bdf8f0 (exchange). It runs from the tracker/owner-map address
setup at 0x2be3e9c to the sweep call at 0x2be4149 (slot 0x64e7908 -> 0x3be7fc0) or to the skip target 0x2be4243.
Executed for real: every instruction of the slice, NaiveDateTime::checked_sub_signed 0x162a160 (slot 0x64e1270)
and the functions it reaches by direct call, and the calendar-hour helper 0x1567ad0 (slot 0x64e0f58).
Hooked: the pending pass 0x3be8660 (slot 0x64e7900, arguments recorded), Instant::now 0x5c842e0, the owner-set
builder 0x2a8ccc0 (arguments and the counter it is handed are recorded) and the panic slots.

    python3 -B research/work-items/RE-001-i3914-l1-shared-sweep-caller-exec/verify.py [--write]
"""
import hashlib
import json
import random
import struct
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402,F401
from x86_115 import (RAX, RBX, RCX, RDI, RDX, RSI, RSP, HEAP_BASE, STACK_TOP, POISON,  # noqa: E402
                     Halt, Machine, decode, load_image)

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
M64 = (1 << 64) - 1

OWNER_FN = 0x2bdf8f0        # begin-block function holding the slice (FDE checked)
START = 0x2be3e9c           # lea r14, [rbx + 0x3af0]
PENDING_SITE = 0x2be3ecd    # call [0x64e7900] -> 0x3be8660
OWNER_SITE = 0x2be4066      # call 0x2a8ccc0
SWEEP_SITE = 0x2be4149      # call [0x64e7908] -> 0x3be7fc0 (stop before executing it)
SKIP = 0x2be4243            # equal delayed hours jump here (stop)
INSTANT_NOW = 0x5c842e0     # std Instant::now (clock_gettime CLOCK_MONOTONIC)
OWNER_SET = 0x2a8ccc0
EPOCH_TIME = 0x7bd538       # 12-byte fallback date-time selected by both date checks
SLOT_REAL = {
    0x64e1270: 0x162a160,   # NaiveDateTime::checked_sub_signed
    0x64e0f58: 0x1567ad0,   # calendar hour of a date-time
    0x64e0f78: 0x162a9a0,   # NaiveTime::overflowing_add_signed (reached from 0x162a160)
    0x64e0aa0: 0x16290d0,   # NaiveDate add days (reached from 0x162a160)
}
SLOT_HOOK = {0x64e7900: 0x3be8660}      # pending pass, hooked (executed in RE-001-i3914-l1-shared-pending-expiry-exec)
SWEEP_SLOT = (0x64e7908, 0x3be7fc0)
PANIC_SLOTS = {
    0x64df520: "panic_const", 0x64df570: "panic_570", 0x64df620: "panic_bounds", 0x64df6d0: "panic_6d0",
    0x64df730: "panic_730", 0x64df770: "panic_770", 0x64df830: "panic_830", 0x64df848: "panic_sub",
    0x64df6b8: "panic", 0x64df5d0: "panic_5d0", 0x64df6a0: "unwrap_failed", 0x64e0ac0: "u8_display",
    0x64df4c0: "panic_in_cleanup", 0x64e00c0: "slot_64e00c0", 0x64e0820: "slot_64e0820", 0x64df6f0: "slot_64df6f0",
}
FORMAT_ERR = 0x150d950      # anyhow format_err on the hour helper's error path (hooked as a panic)
HOOK_BASE = 0xC0DE0000

RSP0 = STACK_TOP - 0x2000
EXCH = HEAP_BASE + 0x1000   # exchange object; offsets used: +0x60 clock, +0x968 users, +0x3af0 tracker, +0x4230 counter
VECTORS = ROOT / "src/node115-agent-erase-state/tests/sweep_caller_vectors.tsv"

EPOCH_DAY = 719163          # CE day of 1970-01-01
MIN_DAY, MAX_DAY = -95746129, 95745399   # chrono 0.4 range: -262143-01-01 .. 262142-12-31 as CE days
TWO_DAYS_MS = 172_800_000


def require(cond, message):
    if not cond:
        raise SystemExit("FAIL: " + message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


# ------------------------------------------------------------------------------------------- independent model

def year_start(y):
    """Days from the start of a 400-year cycle (year 0, a leap year) to 1 January of year y (0 <= y < 400)."""
    return 365 * y + (y + 3) // 4 - (y + 99) // 100 + (y + 399) // 400


def packed_date(ce_day):
    """chrono 0.4 NaiveDate (year << 13 | ordinal << 4 | flags) for a proleptic-Gregorian CE day number."""
    cycle, rem = divmod(ce_day + 365, 146097)
    y = max(k for k in range(400) if year_start(k) <= rem)
    leap = y % 4 == 0 and (y % 100 != 0 or y == 0)
    flags = (0 if leap else 8) | ((year_start(y) + 3) % 7 + 1)
    return (((cycle * 400 + y) << 13) | ((rem - year_start(y) + 1) << 4) | flags) & 0xFFFFFFFF


VARIANTS = {   # alternative readings; each must be refuted by at least one target run
    "hour_not_delayed": "the hour is taken from the clock itself, not ten seconds earlier",
    "no_epoch_clamp": "times before 1970 keep their own hour instead of the midnight fallback",
    "clamp_includes_epoch_day": "a delayed time on 1970-01-01 also falls back to midnight",
    "day_not_hour": "the gate compares calendar days instead of hours",
    "counter_mod_5": "the stored counter is reduced modulo 5",
    "counter_wraps": "the counter increment wraps to 0 at u64::MAX instead of saturating",
    "counter_new_passed": "the owner-set builder is handed the updated counter",
    "floor_no_margin": "the nonce floor is the clock in milliseconds without the two-day margin",
    "floor_no_clamp": "a clock before 1970 is not clamped to 0 before the margin is subtracted",
    "floor_whole_seconds": "the floor drops the millisecond part of the nanoseconds",
}


def delayed_hour(t, variant=None):
    day, sec, nanos = t
    shift = 0 if variant == "hour_not_delayed" else 10
    total = day * 86400 + sec - shift          # a leap extension sits at second 59 and cannot cross an hour here
    sday, ssec = divmod(total, 86400)
    if variant == "day_not_hour":
        return sday if sday >= EPOCH_DAY else EPOCH_DAY
    if variant == "no_epoch_clamp":
        return ssec // 3600
    if sday < EPOCH_DAY or (variant == "clamp_includes_epoch_day" and sday == EPOCH_DAY):
        return 0
    return ssec // 3600


def floor_of(t, variant=None):
    day, sec, nanos = t
    ms = (day - EPOCH_DAY) * 86_400_000 + sec * 1000 + (0 if variant == "floor_whole_seconds" else nanos // 1_000_000)
    if variant != "floor_no_clamp":
        ms = max(ms, 0)
    if variant == "floor_no_margin":
        return ms & M64
    return max(ms - TWO_DAYS_MS, 0) if ms >= 0 else (ms - TWO_DAYS_MS) & M64


def model(case, variant=None):
    prev, now, counter = case["prev"], case["now"], case["counter"]
    if delayed_hour(prev, variant) == delayed_hour(now, variant):
        return dict(branch="skip", counter_out=counter)
    inc = (counter + 1) & M64 if variant == "counter_wraps" else min(counter + 1, M64)
    new = inc % (5 if variant == "counter_mod_5" else 40)
    return dict(branch="sweep", passed=new if variant == "counter_new_passed" else counter, counter_out=new,
                floor=floor_of(now, variant))


# ---------------------------------------------------------------------------------------------- emulation

class Panicked(Exception):
    pass


class Harness:
    def __init__(self, image, reach, patches=None):
        self.m = m = Machine(image, patches)
        m.step_limit = 200_000
        m.real = frozenset(reach)
        for slot, target in SLOT_REAL.items():
            m.memory.statics[slot] = target
        for k, slot in enumerate(sorted(SLOT_HOOK) + [SWEEP_SLOT[0]] + sorted(PANIC_SLOTS)):
            fake = HOOK_BASE + 0x10 * k
            m.memory.statics[slot] = fake
            if slot in SLOT_HOOK:
                m.slots[fake] = self.h_pending
            elif slot == SWEEP_SLOT[0]:
                m.slots[fake] = self.h_unexpected
            else:
                m.slots[fake] = self.panic_hook(PANIC_SLOTS[slot])
        m.calls[INSTANT_NOW] = self.h_now
        m.calls[OWNER_SET] = self.h_owner
        m.calls[FORMAT_ERR] = self.panic_hook("format_err")

    def rd(self, a, n=8):
        return self.m.memory.read(a, n)

    def wr(self, a, v, n=8):
        self.m.memory.write(a, n, v)

    def h_pending(self, m):
        self.log.append(("pending", m.regs[RDI], m.regs[RSI], m.regs[RDX], self.words(m.regs[RSI])))

    def h_now(self, m):
        self.log.append(("instant",))
        m.regs[RAX], m.regs[RDX] = 0x1234, 0x5678
        m.keep_rdx = True

    def h_owner(self, m):
        self.log.append(("owner", m.regs[RDI], m.regs[RSI], m.regs[RDX], m.regs[RCX], self.rd(m.regs[RDX]),
                         self.rd(EXCH + 0x4230)))
        for i in range(9):
            self.wr(m.regs[RDI] + 8 * i, 0x0E000000 + i)

    def h_unexpected(self, m):
        raise Halt("sweep slot reached through a hook")

    def panic_hook(self, role):
        def hook(m):
            raise Panicked(role)
        return hook

    def words(self, a):
        return tuple(self.rd(a + 4 * i, 4) for i in range(3))

    def put_time(self, a, t):
        day, sec, nanos = t
        for i, v in enumerate((packed_date(day), sec, nanos)):
            self.wr(a + 4 * i, v, 4)

    def run(self, case):
        m = self.m
        m.memory.reset(0x6000)
        self.log = []
        self.put_time(EXCH + 0x60, case["now"])
        self.wr(EXCH + 0x4230, case["counter"])
        self.wr(RSP0 + 0x18, EXCH)
        self.wr(RSP0 + 0x118, EXCH + 0x60)
        self.put_time(RSP0 + 0x480, case["prev"])
        self.put_time(RSP0 + 0x1c0, case["pending"])
        m.regs = [POISON] * 16
        m.regs[RSP], m.regs[RBX] = RSP0, EXCH
        m.unsupported_flags = set(("cf", "of", "zf", "sf", "pf"))
        pc = START
        steps = m.step_limit
        while pc not in (SWEEP_SITE, SKIP):
            steps -= 1
            if steps < 0:
                raise Halt("step limit")
            row = m.cache.get(pc)
            if row is None:
                row = m.cache[pc] = decode(m.read_code, pc)
            m.seen.add(pc)
            m.steps += 1
            pc = m.step(row)
        require(m.regs[RSP] == RSP0, "stack balanced at the stop")
        kinds = [e[0] for e in self.log]
        pend = self.log[0]
        require(kinds[0] == "pending" and pend[1] == EXCH + 0x3af0 and pend[3] == EXCH + 0x968, "pending call args")
        got = dict(pending_time=pend[4], counter_out=self.rd(EXCH + 0x4230))
        if pc == SKIP:
            require(kinds == ["pending"], "skip path makes no other call")
            got["branch"] = "skip"
            return got
        require(kinds == ["pending", "instant", "owner"], "sweep path call order")
        own = self.log[2]
        require(own[1] == RSP0 + 0x60 and own[2] == EXCH + 0x968 and own[4] == EXCH, "owner-set call args")
        require(own[3] == RSP0 + 0x300, "owner-set counter pointer is stack +0x300")
        require(own[6] == got["counter_out"], "counter stored before the owner-set call")
        regs = m.regs
        require(regs[RDI] == EXCH + 0x3af0 and regs[RSI] == RSP0 + 0x60, "sweep tracker and owner set")
        require(regs[RCX] == RSP0 + 0x3f0, "sweep time pointer is stack +0x3f0")
        got.update(branch="sweep", passed=own[5], floor=regs[RDX], sweep_time=self.words(regs[RCX]))
        return got


def view(case, got):
    if isinstance(got, str):
        return got
    out = {k: got[k] for k in ("branch", "counter_out", "passed", "floor") if k in got}
    return out


# ------------------------------------------------------------------------------------------------- facts

def facts(image):
    blob = image.blob
    require(digest(blob) == SHA, "wrong target")
    rel = image.relative()
    for slot, target in list(SLOT_REAL.items()) + list(SLOT_HOOK.items()) + [SWEEP_SLOT]:
        require(rel.get(slot) == target, "slot %#x is RELATIVE to %#x" % (slot, target))
    lo, hi = image.exact_fde(OWNER_FN)
    require(lo == OWNER_FN and lo < START and SKIP < hi, "slice inside the FDE of 0x2bdf8f0")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    code = bytes(blob[image.offset(lo):image.offset(hi)])
    insns = {i.address: i for i in md.disasm(code, lo)}
    require(sum(i.size for i in insns.values()) == hi - lo, "disassembly covers 0x2bdf8f0")
    want = {
        PENDING_SITE: ("call", "qword ptr [rip + 0x3903a2d]"),
        0x2be3f02: ("call", "qword ptr [rip + 0x38fd368]"),
        0x2be3f59: ("call", "qword ptr [rip + 0x38fcff9]"),
        0x2be3f8f: ("call", "qword ptr [rip + 0x38fd2db]"),
        0x2be3fe9: ("call", "qword ptr [rip + 0x38fcf69]"),
        0x2be3fef: ("cmp", "bl, al"),
        0x2be3ff1: ("je", hex(SKIP)),
        0x2be4001: ("call", hex(INSTANT_NOW)),
        OWNER_SITE: ("call", hex(OWNER_SET)),
        0x2be412e: ("sub", "rdx, 0xa4cb800"),
        SWEEP_SITE: ("call", "qword ptr [rip + 0x39037b9]"),
    }
    for va, (mn, op) in want.items():
        i = insns.get(va)
        require(i is not None and (i.mnemonic, i.op_str) == (mn, op), "instruction at %#x: %s %s" % (va, mn, op))
    slice_insns = [a for a in sorted(insns) if START <= a < SWEEP_SITE]
    ep = struct.unpack_from("<III", blob, image.offset(EPOCH_TIME))
    require(ep == (packed_date(EPOCH_DAY), 0, 0), "fallback 0x7bd538 is 1970-01-01 00:00:00")
    return dict(target_sha256=SHA, fde=[hex(lo), hex(hi)], slice=[hex(START), hex(SWEEP_SITE)],
                slice_instructions=len(slice_insns),
                slice_sha256=digest(code[START - lo:SWEEP_SITE - lo]),
                slots={hex(s): hex(t) for s, t in list(SLOT_REAL.items()) + list(SLOT_HOOK.items()) + [SWEEP_SLOT]},
                fallback_time=dict(address=hex(EPOCH_TIME), words=list(ep))), slice_insns


def reach(image):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    funcs, todo = {}, list(SLOT_REAL.values())
    while todo:
        f = todo.pop()
        if f in funcs or f in (0x63f0a50, FORMAT_ERR):     # _Unwind_Resume import; error formatting (hooked)
            continue
        lo, hi = image.exact_fde(f)
        body = bytes(image.blob[image.offset(lo):image.offset(hi)])
        insns = list(md.disasm(body, lo))
        require(sum(i.size for i in insns) == len(body), "disassembly covers %#x" % lo)
        funcs[f] = (hi, digest(body))
        for i in insns:
            if i.mnemonic in ("call", "jmp") and i.op_str.startswith("0x"):
                t = int(i.op_str, 16)
                if not lo <= t < hi:
                    todo.append(t)
    return funcs


BEGIN_BLOCK = 0x2bdf270     # State::begin_block (RE-010-node115-begin-block-identity), only direct caller of 0x2bdf8f0
PREV_LOAD = 0x2be28ee       # movq 0x2f8(%rsp), %rax: closure pointer, then [+0x10] -> 12-byte time -> stack +0x480


def previous_time_binding(image):
    """Static: stack +0x480 of 0x2bdf8f0 is begin_block's copy of exchange +0x60 taken before the clock update."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def body(f):
        lo, hi = image.exact_fde(f)
        insns = list(md.disasm(bytes(image.blob[image.offset(lo):image.offset(hi)]), lo))
        require(sum(i.size for i in insns) == hi - lo, "disassembly covers %#x" % f)
        return lo, hi, insns
    lo0, hi0, outer = body(BEGIN_BLOCK)
    ins0 = {i.address: (i.mnemonic, i.op_str) for i in outer}
    want0 = {
        0x2bdf281: ("mov", "rbx, rdi"),
        0x2bdf288: ("mov", "eax, dword ptr [rdi + 0x68]"),
        0x2bdf28b: ("mov", "dword ptr [rsp + 0xb0], eax"),
        0x2bdf292: ("mov", "rax, qword ptr [rdi + 0x60]"),
        0x2bdf296: ("mov", "qword ptr [rsp + 0xa8], rax"),
        0x2bdf29e: ("mov", "eax, dword ptr [rsi]"),            # RSI = the new block time, compared with +0x60
        0x2bdf2a0: ("cmp", "eax, dword ptr [rdi + 0x60]"),
        0x2bdf41b: ("mov", "qword ptr [rsp + 0xc8], rbx"),
        0x2bdf423: ("mov", "qword ptr [rsp + 0xd0], rsi"),
        0x2bdf42b: ("lea", "rdx, [rsp + 0xa8]"),
        0x2bdf433: ("mov", "qword ptr [rsp + 0xd8], rdx"),
        0x2bdf491: ("lea", "rdi, [rsp + 0xc8]"),
        0x2bdf499: ("call", hex(OWNER_FN)),
    }
    for va, w in want0.items():
        require(ins0.get(va) == w, "begin_block instruction at %#x: %s" % (va, w))
    # 0xa8(%rsp) is written only at entry (no other store to [rsp + 0xa8..0xb3] in the FDE)
    writes = [i.address for i in outer if i.mnemonic.startswith("mov") and
              any(i.op_str.startswith("%s ptr [rsp + %#x]" % (w, off))
                  for w in ("qword", "dword", "word", "byte") for off in range(0xa8, 0xb4))]
    require(writes == [0x2bdf28b, 0x2bdf296], "stack +0xa8 written only at entry")
    base, text = image.text_bytes()
    e8 = [base + k for k in range(len(text) - 4) if text[k] == 0xE8 and
          base + k + 5 + struct.unpack_from("<i", text, k + 1)[0] == OWNER_FN]
    require(e8 == [0x2bdf499], "0x2bdf499 is the only call rel32 to 0x2bdf8f0: %s" % [hex(a) for a in e8])
    require(OWNER_FN not in image.relative().values(), "no RELATIVE slot names 0x2bdf8f0")
    lo1, hi1, inner = body(OWNER_FN)
    ins1 = {i.address: (i.mnemonic, i.op_str) for i in inner}
    want1 = {
        0x2bdf901: ("mov", "rbx, rdi"),
        0x2bdf90e: ("mov", "qword ptr [rsp + 0x2f8], rbx"),
        PREV_LOAD: ("mov", "rax, qword ptr [rsp + 0x2f8]"),
        0x2be28f6: ("mov", "rax, qword ptr [rax + 0x10]"),
        0x2be28fa: ("mov", "rcx, qword ptr [rax]"),
        0x2be28fd: ("mov", "qword ptr [rsp + 0x480], rcx"),
        0x2be2905: ("mov", "eax, dword ptr [rax + 8]"),
        0x2be2908: ("mov", "dword ptr [rsp + 0x488], eax"),
        0x2be3ed3: ("mov", "eax, dword ptr [rsp + 0x488]"),
        0x2be3ede: ("mov", "rax, qword ptr [rsp + 0x480]"),
        # stack +0x1c0: [closure +0x08] (begin_block's new-time argument), read back at 0x2be3eaa/0x2be3eb5
        0x2be1dd0: ("mov", "rax, qword ptr [rsp + 0x2f8]"),
        0x2be1dd8: ("mov", "rax, qword ptr [rax + 8]"),
        0x2be1ddc: ("mov", "ecx, dword ptr [rax + 8]"),
        0x2be1ddf: ("mov", "dword ptr [rsp + 0x1c8], ecx"),
        0x2be1de6: ("mov", "rcx, qword ptr [rax]"),
        0x2be1de9: ("mov", "qword ptr [rsp + 0x1c0], rcx"),
        0x2be3eaa: ("mov", "eax, dword ptr [rsp + 0x1c8]"),
        0x2be3eb5: ("mov", "rax, qword ptr [rsp + 0x1c0]"),
        # the one place the address of +0x480 is taken: RSI of 0x2bed270 (checked below)
        0x2be3b26: ("lea", "rsi, [rsp + 0x480]"),
        0x2be3b31: ("call", "0x2bed270"),
    }
    for va, w in want1.items():
        require(ins1.get(va) == w, "0x2bdf8f0 instruction at %#x: %s" % (va, w))
    # Control-flow reachability inside 0x2bdf8f0: no other store to [rsp + 0x2f8] or [rsp + 0x480..0x48b]
    # can reach the loads at PREV_LOAD / 0x2be3ed3.
    order = [i.address for i in inner]
    nxt = {a: b for a, b in zip(order, order[1:])}
    succ = {}
    indirect = []
    for i in inner:
        s = []
        if i.mnemonic == "jmp":
            if i.op_str.startswith("0x"):
                s.append(int(i.op_str, 16))
            else:
                indirect.append(i.address)
        elif i.mnemonic == "ret" or (i.mnemonic == "call" and i.op_str.startswith("0x") and
                                     int(i.op_str, 16) == 0x63f0a50):
            pass
        elif i.mnemonic.startswith("j"):
            s += [int(i.op_str, 16), nxt.get(i.address)]
        else:
            s.append(nxt.get(i.address))
        succ[i.address] = [t for t in s if t is not None and lo1 <= t < hi1]

    def reachable(src):
        seen, todo = set(), [src]
        while todo:
            a = todo.pop()
            for t in succ.get(a, ()):
                if t not in seen:
                    seen.add(t)
                    todo.append(t)
        return seen
    slot_writes = {}
    for i in inner:
        if not i.mnemonic.startswith("mov") and i.mnemonic not in ("lea",):
            continue
        dst = i.op_str.split(", ")[0]
        src = i.op_str.split(", ")[-1]
        for off, name in ([(0x2f8 + k, "0x2f8") for k in range(8)] + [(0x480 + k, "0x480") for k in range(12)] +
                          [(0x1c0 + k, "0x1c0") for k in range(12)]):
            if dst.endswith("ptr [rsp + %#x]" % off):
                slot_writes.setdefault(name, []).append(i.address)
            if i.mnemonic == "lea" and src == "[rsp + %#x]" % off:
                slot_writes.setdefault("lea " + name, []).append(i.address)
    require(slot_writes.get("0x2f8", [])[:1] == [0x2bdf90e], "first +0x2f8 store at entry")
    require(slot_writes.get("0x1c0") == [0x2be1ddf, 0x2be1de9], "+0x1c0 stored only at 0x2be1ddf/0x2be1de9")
    require(slot_writes.get("lea 0x480") == [0x2be3b26] and "lea 0x2f8" not in slot_writes and
            slot_writes.get("lea 0x1c0") == [0x2bea07d], "addresses of +0x480/+0x1c0 taken only at 0x2be3b26/0x2bea07d")
    # 0x2bed270 receives &+0x480 in RSI: no instruction in its FDE writes memory based on RSI or R14 (the register it
    # parks RSI in at 0x2bed337); the pointer is read at 0x2bed3b6 and 0x2bed42d.
    lo2, hi2, callee = body(0x2bed270)
    ins2 = {i.address: (i.mnemonic, i.op_str) for i in callee}
    for va, w in {0x2bed337: ("mov", "r14, rsi"), 0x2bed35c: ("mov", "rsi, r14"), 0x2bed51b: ("mov", "rsi, r14"),
                  0x2bed3b6: ("mov", "eax, dword ptr [rsi + 4]"), 0x2bed42d: ("cmp", "dword ptr [rsi], ebp")}.items():
        require(ins2.get(va) == w, "0x2bed270 instruction at %#x: %s" % (va, w))
    via = [hex(i.address) for i in callee if i.mnemonic not in ("cmp", "test") and
           any(i.op_str.startswith("%s ptr [%s" % (w, r)) for w in ("byte", "word", "dword", "qword", "xmmword")
               for r in ("rsi", "r14"))]
    require(not via, "0x2bed270 never stores through rsi or r14: %s" % via)
    late = {}
    for name, sites in slot_writes.items():
        if name.startswith("lea"):
            continue
        load = {"0x2f8": PREV_LOAD, "0x480": 0x2be3ed3, "0x1c0": 0x2be3eaa}[name]
        for a in sites:
            if a in (0x2bdf90e, 0x2be28fd, 0x2be2908, 0x2be1ddf, 0x2be1de9):
                continue
            r = reachable(a)
            # an indirect jump could go anywhere: reaching one counts as reaching the load
            late[hex(a)] = load in r or any(j in r for j in indirect)
    require(not any(late.values()), "no later store to +0x2f8 / +0x480 reaches the loads: %s" % late)
    esc = reachable(0x2bea07d)    # &+0x1c0 goes to 0x2dcf770 at 0x2bea088: only after the pending pass
    require(0x2be3eaa not in esc and not any(j in esc for j in indirect), "&+0x1c0 escape cannot reach 0x2be3eaa")
    r2f8 = [a for a in slot_writes["0x2f8"] if a != 0x2bdf90e]
    require(not any(0x2be1dd0 in reachable(a) or any(j in reachable(a) for j in indirect) for a in r2f8),
            "no later +0x2f8 store reaches the +0x1c0 copy at 0x2be1dd0")
    return dict(begin_block=hex(BEGIN_BLOCK), call_site="0x2bdf499", indirect_jumps=[hex(a) for a in indirect], closure="stack +0xc8 = (state, new time ptr, "
                "&copy of state +0x60 taken at 0x2bdf288..0x2bdf296, &flag)", previous_time_load=hex(PREV_LOAD),
                pending_time_load="0x2be1dd0", address_taken={"0x480": "0x2be3b26 -> rsi of 0x2bed270 (read only)",
                               "0x1c0": "0x2bea07d -> rdx of 0x2dcf770 (cannot reach 0x2be3eaa)"},
                other_slot_stores_unreachable=sorted(late))


# ------------------------------------------------------------------------------------------------- cases

def t_of(day, sec, nanos=0):
    return (day, sec, nanos)


def shift(t, seconds):
    day, sec, nanos = t
    total = day * 86400 + sec + seconds
    d, s = divmod(total, 86400)
    return (d, s, nanos if nanos < 10**9 else nanos - 10**9)


def fixed_cases():
    E = EPOCH_DAY
    cases = []

    def add(tag, prev, now, counter=7):
        cases.append(dict(tag=tag, prev=prev, now=now, counter=counter))
    # hour edges: ten seconds past the hour is the cut
    for d in (E, E + 1, 738000, 739500):
        for h in (0, 1, 13, 23):
            base = h * 3600
            add("edge", t_of(d, base + 9, 999_999_999), t_of(d, base + 10, 0))
            add("edge", t_of(d, base + 10, 0), shift(t_of(d, base + 3609, 999_999_999), 0))
            add("edge", t_of(d, base + 10, 0), shift(t_of(d, base + 3610, 0), 0))
    # around the epoch and the fallback
    add("epoch", t_of(E - 1, 86399, 0), t_of(E, 0, 0))
    add("epoch", t_of(E, 0, 0), t_of(E, 10, 0))
    add("epoch", t_of(E, 9, 0), t_of(E, 3610, 0))
    add("epoch", t_of(E, 3609, 0), t_of(E, 3610, 0))
    add("epoch", t_of(E - 1, 7200, 0), t_of(E, 3610, 0))
    add("epoch", t_of(E - 1, 3610, 0), t_of(E - 2, 7210, 0))
    add("epoch", t_of(E, 86399, 0), t_of(E + 1, 9, 0))
    add("epoch", t_of(E, 3610, 0), t_of(E - 400, 3610, 0))
    add("epoch", t_of(E + 1, 0, 0), t_of(E + 1, 10, 0))
    # same hour on other days, backwards time, leap nanoseconds at second 59
    add("days", t_of(739000, 5000, 0), t_of(739001, 5000, 0))
    add("days", t_of(739000, 5000, 0), t_of(739500, 4000, 0))
    add("back", t_of(739000, 9000, 0), t_of(739000, 2000, 0))
    add("leap", t_of(739000, 3599, 1_500_000_000), t_of(739000, 3610, 0))
    add("leap", t_of(739000, 3609, 0), t_of(739000, 3599, 1_999_999_999))
    add("leap", t_of(739000, 3609, 0), t_of(739000, 3659, 1_000_000_000))
    add("leap", t_of(739000, 86399, 1_999_999_999), t_of(739001, 9, 0))
    # chrono range ends: checked_sub_signed overflows below the minimum date
    add("range", t_of(MIN_DAY, 0, 0), t_of(MIN_DAY, 9, 999_999_999))
    add("range", t_of(MIN_DAY, 5, 0), t_of(739000, 4000, 0))
    add("range", t_of(MAX_DAY, 86399, 999_999_999), t_of(739000, 4000, 0))
    add("range", t_of(739000, 4000, 0), t_of(MAX_DAY, 86399, 999_999_999))
    add("range", t_of(739000, 4000, 0), t_of(MAX_DAY, 86399, 1_999_999_999))
    add("range", t_of(739000, 40000, 0), t_of(MIN_DAY, 4000, 0))
    # nonce floor: millisecond clamp and the two-day margin (prev two hours earlier forces the sweep)
    for ms in (0, 1, 999, 172_799_999, 172_800_000, 172_800_001, 172_801_000, 1_700_000_000_123):
        day, rem = divmod(ms, 86_400_000)
        sec, msr = divmod(rem, 1000)
        for sub in (0, 999_999):
            now = (E + day, sec, msr * 1_000_000 + sub)
            add("floor", shift(now, -7200), now)
    for nanos in (999_999, 1_000_000, 999_999_999, 1_000_000_000, 1_999_999_999):
        now = (E + 2, 59, nanos)
        add("floor", shift(now, -7200), now)
    add("floor", t_of(E - 3, 0, 0), t_of(E - 1, 86399, 999_999_999))
    # counter extremes
    for c in (0, 1, 38, 39, 40, 41, 79, 80, 2**32, M64 - 1, M64):
        add("counter", t_of(739000, 100, 0), t_of(739000, 7300, 0), c)
    add("counter", t_of(739000, 100, 0), t_of(739000, 200, 0), M64)
    return cases


def random_cases(rng, n):
    cases = []
    for i in range(n):
        kind = rng.randrange(4)
        if kind == 0:
            day = rng.randrange(EPOCH_DAY - 3, EPOCH_DAY + 4)
        elif kind == 1:
            day = rng.randrange(730000, 740000)
        else:
            day = rng.randrange(MIN_DAY + 1, MAX_DAY)
        sec = rng.randrange(86400)
        nanos = rng.randrange(10**9)
        if sec % 60 == 59 and rng.randrange(4) == 0:
            nanos += 10**9
        now = (day, sec, nanos)
        gap = rng.choice((0, 1, 9, 10, 11, 600, 3599, 3600, 3601, 7200, 86400, rng.randrange(-200000, 200000)))
        prev = shift(now, -gap)
        if not MIN_DAY <= prev[0] <= MAX_DAY:
            prev = now
        if prev[2] >= 10**9 and prev[1] % 60 != 59:
            prev = (prev[0], prev[1], prev[2] - 10**9)
        counter = rng.choice((rng.randrange(80), rng.randrange(1 << 64), M64))
        cases.append(dict(tag="random", prev=prev, now=now, counter=counter))
    return cases


def signed_packed(day):
    p = packed_date(day)
    return p - (1 << 32) if p & 0x80000000 else p


def tsv_line(i, case, got):
    def w(t):
        return "%d.%d.%d" % t
    return "\t".join([str(i), w(case["prev"]), w(case["now"]),
                      "%d.%d" % (signed_packed(case["prev"][0]), signed_packed(case["now"][0])),
                      str(case["counter"]), got["branch"], str(got.get("passed", "-")), str(got["counter_out"]),
                      str(got.get("floor", "-"))])


# --------------------------------------------------------------------------------------------------- main

MUTANTS = [   # (address, new bytes, description): each must change at least one case result
    (0x2be3ef8, b"\xba\x0b", "first duration 10 s -> 11 s (previous clock)"),
    (0x2be3f85, b"\xba\x0b", "second duration 10 s -> 11 s (exchange clock)"),
    (0x2be3fef, b"\x38\xc0", "cmp bl, al -> cmp al, al (hours always equal)"),
    (0x2be4029, b"\x48\x0f\x44\xc8", "cmovne -> cmove (saturation test inverted)"),
    (0x2be403d, b"\x48\xc1\xea\x03", "shr rdx, 2 -> 3 (modulus 80)"),
    (0x2be412a, b"\x48\x0f\x4d\xd0", "cmovle -> cmovge (millisecond clamp inverted)"),
    (0x2be4132, b"\x4d", "two-day margin 0xa4cb800 -> 0xa4c4d00"),
    (0x2be4135, b"\x48\x0f\x40\xd0", "cmovb -> cmovo (margin no longer saturates)"),
    (0x2be412e, b"\x48\x81\xea\x00\xb8\x4c\x0a", "control: identical bytes"),
]


EXPECTED_OFFLINE_LOG_EXACT = ['previous time: stack +0x480 <- [closure +0x10] <- begin_block 0x2bdf270 copy of exchange +0x60 at entry; call 0x2bdf499 is the only caller; later slot stores reaching the loads: none of 3', "pending time: stack +0x1c0 <- [closure +0x08] (begin_block's new-time argument); &+0x480 escapes only to 0x2bed270, which never stores through it", 'target a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'slice 0x2be3e9c..0x2be4149: 145 instructions, sha256 9ecdc7b520f5600fb46d833b3401c07a5c846b3136c2458408ba0f1e8261b466', 'executed callee FDEs: 0x1567ad0, 0x16290d0, 0x162a160, 0x162a9a0', 'cases 524: sweep 170, skip 354; mismatches 0', 'slice instructions visited 145 of 145; total visited 402, steps 193654', 'slice instructions not visited: ', 'variant hour_not_delayed           refuted by 37 cases', 'variant no_epoch_clamp             refuted by 77 cases', 'variant clamp_includes_epoch_day   refuted by 21 cases', 'variant day_not_hour               refuted by 152 cases', 'variant counter_mod_5              refuted by 152 cases', 'variant counter_wraps              refuted by 32 cases', 'variant counter_new_passed         refuted by 170 cases', 'variant floor_no_margin            refuted by 167 cases', 'variant floor_no_clamp             refuted by 3 cases', 'variant floor_whole_seconds        refuted by 103 cases', 'case tags: back 1, counter 12, days 2, edge 48, epoch 9, floor 22, leap 4, random 420, range 6', 'mutant 0x2be3ef8 ba0a -> ba0b (first duration 10 s -> 11 s (previous clock)): 16 cases changed', 'mutant 0x2be3f85 ba0a -> ba0b (second duration 10 s -> 11 s (exchange clock)): 36 cases changed', 'mutant 0x2be3fef 38c3 -> 38c0 (cmp bl, al -> cmp al, al (hours always equal)): 170 cases changed', 'mutant 0x2be4029 480f45c8 -> 480f44c8 (cmovne -> cmove (saturation test inverted)): 166 cases changed', 'mutant 0x2be403d 48c1ea02 -> 48c1ea03 (shr rdx, 2 -> 3 (modulus 80)): 92 cases changed', 'mutant 0x2be412a 480f4ed0 -> 480f4dd0 (cmovle -> cmovge (millisecond clamp inverted)): 141 cases changed', 'mutant 0x2be4132 b8 -> 4d (two-day margin 0xa4cb800 -> 0xa4c4d00): 142 cases changed', 'mutant 0x2be4135 480f42d0 -> 480f40d0 (cmovb -> cmovo (margin no longer saturates)): 30 cases changed', 'mutant 0x2be412e 4881ea00b84c0a -> 4881ea00b84c0a (control: identical bytes): 0 cases changed', 'records and vectors match', 'OK']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    write = "--write" in sys.argv
    image = load_image(ROOT / "artifacts/node/115/hl-node", SHA)
    fact, slice_insns = facts(image)
    fact["previous_time"] = previous_time_binding(image)
    print("previous time: stack +0x480 <- [closure +0x10] <- begin_block 0x2bdf270 copy of exchange +0x60 at entry;",
          "call 0x2bdf499 is the only caller; later slot stores reaching the loads: none of",
          len(fact["previous_time"]["other_slot_stores_unreachable"]))
    print("pending time: stack +0x1c0 <- [closure +0x08] (begin_block's new-time argument);",
          "&+0x480 escapes only to 0x2bed270, which never stores through it")
    funcs = reach(image)
    rng = random.Random(3914_0715)
    cases = fixed_cases() + random_cases(rng, 420)
    for c in cases:
        c["pending"] = (rng.randrange(730000, 740000), rng.randrange(86400), rng.randrange(10**9))
    h = Harness(image, funcs)
    lines, mism = [], []
    counts = {"sweep": 0, "skip": 0}
    refuted = {v: 0 for v in VARIANTS}
    for i, case in enumerate(cases):
        got = h.run(case)
        require(got["pending_time"] == tuple([packed_date(case["pending"][0])] + list(case["pending"][1:])),
                "pending pass receives the stack +0x1c0 time")
        if got["branch"] == "sweep":
            require(got["sweep_time"] == (packed_date(case["now"][0]), case["now"][1], case["now"][2]),
                    "sweep receives a copy of exchange +0x60")
        want = model(case)
        if view(case, got) != want:
            mism.append((i, case, view(case, got), want))
        counts[got["branch"]] += 1
        for v in VARIANTS:
            if model(case, v) != view(case, got):
                refuted[v] += 1
        lines.append(tsv_line(i, case, got))
    print("target", SHA)
    print("slice %s..%s: %d instructions, sha256 %s" % (fact["slice"][0], fact["slice"][1],
                                                         fact["slice_instructions"], fact["slice_sha256"]))
    print("executed callee FDEs:", ", ".join("%#x" % f for f in sorted(funcs)))
    seen = h.m.seen
    covered = sum(1 for a in slice_insns if a in seen)
    print("cases %d: sweep %d, skip %d; mismatches %d" % (len(cases), counts["sweep"], counts["skip"], len(mism)))
    print("slice instructions visited %d of %d; total visited %d, steps %d" % (covered, len(slice_insns), len(seen),
                                                                              h.m.steps))
    print("slice instructions not visited:", " ".join("%#x" % a for a in slice_insns if a not in seen))
    for i, case, got, want in mism[:10]:
        print("MISMATCH", i, case, got, want)
    for v, n in refuted.items():
        print("variant %-26s refuted by %d cases" % (v, n))
    require(not mism, "model and target agree")
    require(all(refuted.values()), "every alternative reading is refuted")
    tags = {}
    for c in cases:
        tags[c["tag"]] = tags.get(c["tag"], 0) + 1
    print("case tags:", ", ".join("%s %d" % kv for kv in sorted(tags.items())))
    # target mutants
    mut_rows = []
    for va, data, what in MUTANTS:
        patches = {va + k: b for k, b in enumerate(data)}
        orig = bytes(image.blob[image.offset(va):image.offset(va) + len(data)])
        hm = Harness(image, funcs, patches)
        changed = 0
        for case in cases:
            try:
                got = view(case, hm.run(case))
            except (Halt, SystemExit, Panicked) as e:
                got = "halt: %s" % e
            if got != model(case):
                changed += 1
        control = orig == data
        mut_rows.append(dict(address=hex(va), bytes=data.hex(), original=orig.hex(), what=what, changed=changed,
                             control=control))
        print("mutant %#x %s -> %s (%s): %d cases changed" % (va, orig.hex(), data.hex(), what, changed))
        require((changed == 0) if control else (changed > 0), "mutant outcome at %#x" % va)
    text = "\n".join(lines) + "\n"
    header = "# idx\tprev day.sec.nanos\tnow day.sec.nanos\tpacked prev.now\tcounter\tbranch\tpassed\tcounter_out\tfloor\n"
    records = dict(facts=fact, executed_functions={hex(f): dict(end=hex(v[0]), sha256=v[1]) for f, v in
                                                   sorted(funcs.items())},
                   cases=len(cases), sweep=counts["sweep"], skip=counts["skip"], tags=tags,
                   variants={v: dict(reading=VARIANTS[v], refuted_by=n) for v, n in refuted.items()},
                   mutants=mut_rows, vectors_sha256=digest((header + text).encode()))
    rec_path = HERE / "records.json"
    out = json.dumps(records, indent=1, sort_keys=True) + "\n"
    if write:
        rec_path.write_text(out)
        VECTORS.write_text(header + text)
    else:
        require(rec_path.read_text() == out, "records.json is current")
        require(VECTORS.read_text() == header + text, "vector file is current")
    print("records and vectors", "written" if write else "match")
    print("OK")


if __name__ == "__main__":
    main()
