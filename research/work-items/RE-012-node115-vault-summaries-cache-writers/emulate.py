#!/usr/bin/env python3
"""RE-012 #3921: emulate the #115 small-vault-summary cache constructor and update payload from the target bytes.

Uses the shared offline interpreter tools/x86_115.py; the ELF is never executed. Every external call is a declared
stub keyed by its authentic relocation target, so a redirected call halts instead of reaching a stub. Every memory
write is logged, so a vector states exactly which bytes of the cache object C each function writes. verify.py
imports this module.

Local decode extension (the shared interpreter is not edited): `cvtsi2sd xmm, r/m32` (no REX.W), which the update
payload uses for the nanosecond word of a Duration (0x2a5c449 and 0x2a5c53b).
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

CONSTRUCTOR, UPDATE = 0x2504AF0, 0x2A5C2E0
# GOT slots (RELATIVE unless noted) used by the two functions.
SLOT_ALLOC, SLOT_MEMCPY, SLOT_CAPACITY = 0x64DF480, 0x64DF508, 0x64DF498  # memcpy is GLOB_DAT
SLOT_LOCK_ID, SLOT_METRICS, SLOT_FLAG_PTR = 0x64E1078, 0x64E5C00, 0x64E5BF8
SLOT_DEALLOC, SLOT_LOCK_SLOW, SLOT_UNLOCK_SLOW, SLOT_SAMPLE = 0x64DF4A0, 0x64E0FF0, 0x64E1000, 0x64E1028
NOW, SUB_TIMESPEC, ELEMENT_DROP = 0x5C842E0, 0x5C84210, 0x23297E0  # direct calls
FLAG_STATIC = 0x64FDC1C  # .data byte the constructor copies into C + 0x6c8 (through SLOT_FLAG_PTR)
MEMCPY_STUB = 0xDEAD1000
H = X.HEAP_BASE
C_OBJ, C_SIZE, VEC_IN, NAME, ENV = H + 0x1000, 0x6D0, H + 0x2000, H + 0x2100, H + 0x2200
ARENA = H + 0x10000
LOCK, VEC, FLAG, NO_INSTANT, NANOS_NONE = 0x6A8, 0x6B0, 0x6C8, 0x128, 1_000_000_000
RECORD = 0x78
LOCK_ID_MARK, METRICS_MARK = 0x1D, (0x50, 0x51)  # fill bytes written by the stubs (metrics: ecx = 0 / 1)
LOCATION_ARG = 0x6446358  # the r8 the startup call passes (0x2aed981); the stubs only record it
NAME_TEXT = b"info_handler_small_vault_summaries"


class Machine(X.Machine):
    """The shared interpreter plus the one conversion the update payload needs."""

    def step(self, row):
        if row.op == "cvtsi2sd" and not self.encoding_rex(row) & 8:
            value = self.get(row.b, 4)
            value -= (value >> 31) << 32
            self.set_low(row.a[1], X.to_bits(float(value)))
            return row.next
        return super().step(row)


class Emulator:
    def __init__(self, ximg, patches=None):
        m = Machine(ximg, patches)
        rel = ximg.relative()
        for slot in (SLOT_ALLOC, SLOT_CAPACITY, SLOT_LOCK_ID, SLOT_METRICS, SLOT_FLAG_PTR, SLOT_DEALLOC,
                     SLOT_LOCK_SLOW, SLOT_UNLOCK_SLOW, SLOT_SAMPLE):
            m.memory.statics[slot] = rel.get(slot, 0)
        m.memory.statics[SLOT_MEMCPY] = MEMCPY_STUB
        self.targets = {s: rel.get(s) for s in (SLOT_ALLOC, SLOT_CAPACITY, SLOT_LOCK_ID, SLOT_METRICS,
                                                SLOT_DEALLOC, SLOT_LOCK_SLOW, SLOT_UNLOCK_SLOW, SLOT_SAMPLE)}
        # Hooks are keyed by the targets the authentic relocations name (0x6355830, 0x141e264, 0x154c700,
        # 0x47721f0, 0x635de30, 0x5bb2440, 0x5bb35f0, 0x1562120).
        m.slots.update({
            0x6355830: self._alloc, 0x141E264: self._capacity, 0x154C700: self._lock_id, 0x47721F0: self._metrics,
            0x635DE30: self._dealloc, 0x5BB2440: self._lock_slow, 0x5BB35F0: self._unlock_slow,
            0x1562120: self._sample, MEMCPY_STUB: self._memcpy})
        m.calls.update({NOW: self._now, SUB_TIMESPEC: self._sub_timespec, ELEMENT_DROP: self._element_drop})
        self.m = m
        self._log_writes()
        self.reset()

    def _log_writes(self):
        mem = self.m.memory
        write, put = mem.write, mem.put_bytes

        def logged_write(addr, count, value):
            self.writes.append((addr, count))
            write(addr, count, value)

        def logged_put(addr, data):
            self.writes.append((addr, len(data)))
            put(addr, data)

        mem.write, mem.put_bytes = logged_write, logged_put

    def reset(self):
        self.m.memory.reset()
        self.m.memory.statics.pop(FLAG_STATIC, None)
        self.arena, self.writes, self.events, self.clock = ARENA, [], [], 0
        self.lock_slow_result = 8

    # ----- stubs -------------------------------------------------------------------------------------------------
    def _bump(self, size, align=16):
        self.arena = (self.arena + align - 1) & -align
        ptr, self.arena = self.arena, self.arena + max(size, 1)
        if self.arena > H + X.HEAP_SIZE:
            raise X.Halt("arena exhausted")
        return ptr

    def _alloc(self, m):
        self.events.append(("alloc", m.regs[X.RDI]))
        m.regs[X.RAX] = self._bump(m.regs[X.RDI])

    def _capacity(self, m):
        raise X.Panicked("capacity overflow (%#x, %#x)" % (m.regs[X.RDI], m.regs[X.RSI]))

    def _memcpy(self, m):
        m.memory.copy(m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX])
        m.regs[X.RAX] = m.regs[X.RDI]

    def _lock_id(self, m):
        cap, ptr, length = (m.memory.read(m.regs[X.RSI] + 8 * i, 8) for i in range(3))
        text = m.memory.bytes_at(ptr, length) if length else b""
        self.events.append(("lock_id", m.regs[X.RDI], (cap, length, text), m.regs[X.RDX]))
        m.memory.put_bytes(m.regs[X.RDI], bytes([LOCK_ID_MARK]) * 0x28)

    def _metrics(self, m):
        kind = m.regs[X.RCX] & 0xFFFFFFFF
        self.events.append(("metrics", m.regs[X.RDI], m.memory.bytes_at(m.regs[X.RSI], m.regs[X.RDX]), kind))
        m.memory.put_bytes(m.regs[X.RDI], bytes([METRICS_MARK[kind & 1]]) * 0x2A8)

    def _now(self, m):
        self.clock += 1
        m.regs[X.RAX], m.regs[X.RDX] = 1000 + self.clock, 1000 * self.clock
        m.keep_rdx = True

    def _sub_timespec(self, m):  # Ok(Duration { secs: 0, nanos: 1000 }): every timing stays far below 3 s
        out = m.regs[X.RDI]
        m.memory.write(out, 8, 0)
        m.memory.write(out + 8, 8, 0)
        m.memory.write(out + 16, 4, 1000)

    def _element_drop(self, m):
        vec = m.regs[X.RDI]
        self.events.append(("element_drop", vec, tuple(m.memory.read(vec + 8 * i, 8) for i in range(3)),
                            m.memory.read(C_OBJ + LOCK, 8)))

    def _dealloc(self, m):
        self.events.append(("dealloc", m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]))

    def _lock_slow(self, m):
        self.events.append(("lock_exclusive_slow", m.regs[X.RDI], m.regs[X.RDX] & 0xFFFFFFFF))
        m.memory.write(m.regs[X.RDI], 8, self.lock_slow_result)

    def _unlock_slow(self, m):
        self.events.append(("unlock_exclusive_slow", m.regs[X.RDI], m.regs[X.RSI] & 0xFFFFFFFF))
        m.memory.write(m.regs[X.RDI], 8, 0)

    def _sample(self, m):
        self.events.append(("sample", m.regs[X.RDI] & 0xFFFFFFFF))
        m.regs[X.RAX] = 0

    # ----- runs --------------------------------------------------------------------------------------------------
    def written_ranges(self, base, size):
        return ["%#x..%#x" % tuple(r) for r in self._ranges(base, size)]

    def _ranges(self, base, size):
        """Merged [start, end) offsets of base..base+size that the run wrote (stack and arena writes excluded)."""
        marks = bytearray(size)
        for addr, count in self.writes:
            for a in range(max(addr, base), min(addr + count, base + size)):
                marks[a - base] = 1
        out, start = [], None
        for i, flag in enumerate(list(marks) + [0]):
            if flag and start is None:
                start = i
            elif not flag and start is not None:
                out.append([start, i])
                start = None
        return out

    def construct(self, vec, name, flag=None):
        """Run 0x2504af0(rdi = C, rsi = &vec, rdx/rcx = name, r8 = LOCATION_ARG); return what it wrote into C."""
        self.reset()
        mem = self.m.memory
        if flag is not None:
            mem.statics[FLAG_STATIC] = flag
        mem.put_bytes(VEC_IN, struct.pack("<QQQ", *vec))
        mem.put_bytes(NAME, name if isinstance(name, bytes) and name else b"\0")
        self.writes = []
        length = len(name) if isinstance(name, bytes) else name
        ret = self.m.run(CONSTRUCTOR, {X.RDI: C_OBJ, X.RSI: VEC_IN, X.RDX: NAME, X.RCX: length & X.MASK[8],
                                       X.R8: LOCATION_ARG})
        c = mem.bytes_at(C_OBJ, C_SIZE)
        lock_id = [e for e in self.events if e[0] == "lock_id"]
        metrics = [e for e in self.events if e[0] == "metrics"]
        return {
            "returns_C": ret == C_OBJ,
            "written": self.written_ranges(C_OBJ, C_SIZE),
            "lock_word": "%#x" % struct.unpack_from("<Q", c, LOCK)[0],
            "vector": ["%#x" % w for w in struct.unpack_from("<QQQ", c, VEC)],
            "flag": c[FLAG],
            "no_instant_nanos": struct.unpack_from("<I", c, NO_INSTANT)[0],
            "head_word": struct.unpack_from("<Q", c, 0)[0],
            "name_string": [struct.unpack_from("<Q", c, 0x10)[0], struct.unpack_from("<Q", c, 0x20)[0],
                            mem.bytes_at(struct.unpack_from("<Q", c, 0x18)[0], length).decode() if length else
                            "dangling=%d" % struct.unpack_from("<Q", c, 0x18)[0]],
            "lock_id_from_stub": c[0x130:0x158] == bytes([LOCK_ID_MARK]) * 0x28,
            "metrics_from_stub": [c[0x158:0x400] == bytes([METRICS_MARK[1]]) * 0x2A8,
                                  c[0x400:0x6A8] == bytes([METRICS_MARK[0]]) * 0x2A8],
            "lock_id_args": [[e[2][0], e[2][1], e[2][2].decode(), "%#x" % e[3]] for e in lock_id],
            "metrics_kinds": [e[3] for e in metrics],
        }

    def update(self, old, new, flag, sample_gate, lock_word=0, lock_slow_result=8):
        """Run the write payload 0x2a5c2e0 on env {new vec, &C}; return its effect on C and its external calls."""
        self.reset()
        mem = self.m.memory
        c = bytearray(b"\xa5" * C_SIZE)
        struct.pack_into("<Q", c, LOCK, lock_word)
        struct.pack_into("<QQQ", c, VEC, *old)
        c[FLAG] = flag
        struct.pack_into("<I", c, NO_INSTANT, NANOS_NONE)
        struct.pack_into("<Q", c, 0x3F8, sample_gate)
        mem.put_bytes(C_OBJ, bytes(c))
        mem.put_bytes(ENV, struct.pack("<QQQQ", *new, C_OBJ))
        self.lock_slow_result = lock_slow_result
        self.writes = []
        self.m.run(UPDATE, {X.RDI: ENV})
        after = mem.bytes_at(C_OBJ, C_SIZE)
        events = []
        for e in self.events:
            if e[0] == "element_drop":
                events.append(["element_drop", "C+%#x" % (e[1] - C_OBJ), ["%#x" % w for w in e[2]],
                               "lock word %#x" % e[3]])
            elif e[0] in ("lock_exclusive_slow", "unlock_exclusive_slow"):
                events.append([e[0], "C+%#x" % (e[1] - C_OBJ), "%#x" % e[2]])
            elif e[0] == "dealloc":
                events.append(["dealloc", "%#x" % e[1], "%#x" % e[2], "%#x" % e[3]])
            elif e[0] == "sample":
                events.append(["sample", "%#x" % e[1]])
            else:
                events.append(list(e))
        return {
            "written": self.written_ranges(C_OBJ, C_SIZE),
            "lock_word": "%#x" % struct.unpack_from("<Q", after, LOCK)[0],
            "vector": ["%#x" % w for w in struct.unpack_from("<QQQ", after, VEC)],
            "unchanged_outside_lock_and_vector": after[:LOCK] == bytes(c[:LOCK]) and after[FLAG:] == bytes(c[FLAG:]),
            "events": events,
        }


OLD = (3, H + 0x5000, 2)
NEW = (5, H + 0x6000, 4)
CONSTRUCT_CASES = [  # (name, vec, name bytes or length, .data flag override)
    ("authentic .data flag", (7, H + 0x7000, 6), NAME_TEXT, None),
    ("flag byte 0", (7, H + 0x7000, 6), NAME_TEXT, 0),
    ("flag byte 0x80", (0, 8, 0), NAME_TEXT, 0x80),
    ("empty name", (1, H + 0x7100, 1), b"", None),
]
UPDATE_CASES = [  # (name, old, new, flag, [C + 0x3f8], initial lock word, slow-path result)
    ("uncontended, flag 0", OLD, NEW, 0, 1, 0, 8),
    ("uncontended, flag 1, gate 1", OLD, NEW, 1, 1, 0, 8),
    ("uncontended, flag 1, gate 0", OLD, NEW, 1, 0, 0, 8),
    ("old capacity 0", (0, 8, 0), NEW, 0, 0, 0, 8),
    ("reader holds the lock", OLD, NEW, 0, 0, 0x10, 8),
    ("parked waiter at release", OLD, NEW, 0, 0, 0x10, 9),
]


def vectors(ximg, patches=None):
    emu = Emulator(ximg, patches)
    out = {"constructor": [], "update": []}
    for name, vec, nm, flag in CONSTRUCT_CASES:
        out["constructor"].append([name, emu.construct(vec, nm, flag)])
    try:
        emu.construct((7, H + 0x7000, 6), -1)
        out["constructor_negative_length"] = "returned"
    except X.Panicked as exc:
        out["constructor_negative_length"] = "panics: %s" % exc
    for name, old, new, flag, gate, word, slow in UPDATE_CASES:
        out["update"].append([name, emu.update(old, new, flag, gate, word, slow)])
    return out


# Byte mutations (VA, original hex, replacement hex) applied to a copy of the image (code or data); each must
# change the vectors or stop the run.
EMULATION_CONTROLS = [
    ("constructor lock-word store +0x6a8 -> +0x6a0", [(0x2504E97, "a8", "a0")]),
    ("constructor flag setne -> sete", [(0x2504F48, "95", "94")]),
    ("constructor vector length source rsi+0x10 -> rsi+0x8", [(0x2504B35, "10", "08")]),
    ("update vector length store [r12+0x10] -> [r12+0x18]", [(0x2A5C4B9, "10", "18")]),
    ("update element drop and store base +0x6b0 -> +0x6b8", [(0x2A5C489, "b0", "b8")]),
    ("update dealloc size cap*0x78 -> cap*0x70", [(0x2A5C4A8, "78", "70")]),
    ("update writer value 8 -> 0x10", [(0x2A5C328, "08", "10")]),
    ("update flag read +0x6c8 -> +0x6c9", [(0x2A5C2F8, "c8", "c9")]),
    (".data flag byte 0x64fdc1c 1 -> 0", [(FLAG_STATIC, "01", "00")]),
]
