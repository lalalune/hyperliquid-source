#!/usr/bin/env python3
"""RE-005 #3907: both #115 AbciStreamGreeting encoders run end to end on values the #115 decoders built.

  enc_a  decoder 0x2ceaf00 -> two-pass encode_to_vec 0x232b860 (size 0x2cd6aa0, write 0x2cd6de0)
  enc_b  decoder 0x5821aa0 -> two-pass encode_to_vec 0x58238a0 (size 0x58200f0, write 0x5820410)

Each row decodes one wire input with the copy's own outer decoder (target code), so the encoders read a
native value that #115 itself built: the byte vector, the u64 fields, and the 128-byte GreetingHash with
its vectors of signatures, its two signature maps (ring or B-tree) or its boxed three records. The
two-pass wrapper then sizes the value, allocates exactly that many bytes and writes it. A second run calls
the writer alone on an empty Vec, so every growth step of the writer is exercised. Some rows move the live
rows of a decoded ring map so that its head is nonzero and the rows wrap around the buffer (same order). The rows record the
size, the written bytes, the final capacity and length, and every allocator call of each phase. A few
rows refuse one allocation of the encode phase. Library calls are recorded test doubles: malloc,
realloc, sized dealloc, calloc, memcpy, memmove, memcmp, the allocation-error handlers and the core panic
entries. The ELF is read as data after its SHA-256 check (tools/x86_115.py) and never executed.

    python3 research/work-items/RE-005-i3907-greeting-encode-emulation/verify.py          # check
    python3 research/work-items/RE-005-i3907-greeting-encode-emulation/verify.py --write  # regenerate
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

OUT = HERE / "vectors.tsv"
SUMMARY = HERE / "verification.json"
M = (1 << 64) - 1
DISCOVER = os.environ.get("DISCOVER") == "1"

COPIES = {
    # decoder, two-pass wrapper, size pass, writer
    "enc_a": (0x2CEAF00, 0x232B860, 0x2CD6AA0, 0x2CD6DE0),
    "enc_b": (0x5821AA0, 0x58238A0, 0x58200F0, 0x5820410),
}
# Every function interpreted as target code (call targets found by DISCOVER=1, plus the six entry points);
# each must be an FDE start (extents are checked and recorded). The decode-phase functions are the ones the
# earlier decoder packets ran; verification.json reports which functions the encode phase reaches.
REAL = (
    0x1CE3230, 0x22C8F60, 0x2318520, 0x231DC90, 0x231E050, 0x232B860, 0x232BD60, 0x232BE90, 0x232C5F0,
    0x232CFE0, 0x232D750, 0x232D9E0, 0x23ABF60, 0x23B6CC0, 0x2455370, 0x2455520, 0x2455870, 0x2455C00,
    0x24D0960, 0x24E80F0, 0x24E82A0, 0x24E84C0, 0x24E8690, 0x24E8860, 0x26C75F0, 0x2702610, 0x2702730,
    0x27392F0, 0x2787FD0, 0x2788050, 0x27880F0, 0x2788120, 0x2935C50, 0x2935E30, 0x29360E0, 0x2941350,
    0x2A01180, 0x2A01300, 0x2CD6AA0, 0x2CD6DE0, 0x2CD7830, 0x2CD79C0, 0x2CD7AC0, 0x2CD7BB0, 0x2CD7CA0,
    0x2CD7D20, 0x2CD7D90, 0x2CD80F0, 0x2CD9710, 0x2CE1DC0, 0x2CEAF00, 0x2DAFD30, 0x2DD25F0, 0x2E3C0F0,
    0x36F7CD0, 0x36FB2D0, 0x3E026B0, 0x3EA83E0, 0x4CC7770, 0x4DC0330, 0x4DE6040, 0x4E05C10, 0x4E62F90,
    0x4E9AD30, 0x4EBECA0, 0x4F3B0F0, 0x4F3B530, 0x4F50B70, 0x4F52F10, 0x51599D0, 0x5166D60, 0x51FF060,
    0x51FFAA0, 0x53E6AA0, 0x53FE830, 0x542BFD0, 0x542EFE0, 0x5434B30, 0x5801CA0, 0x581FEC0, 0x58200F0,
    0x5820410, 0x5821150, 0x5821250, 0x5821340, 0x5821430, 0x58214B0, 0x5821540, 0x5821AA0, 0x58220E0,
    0x58221E0, 0x5822260, 0x5822370, 0x58223A0, 0x58223D0, 0x5822490, 0x58225C0, 0x5822910, 0x5822B90,
    0x58238A0, 0x58253F0, 0x5825BB0, 0x5826110, 0x5827110, 0x5827760, 0x5827930, 0x5827AE0, 0x582B520,
    0x5963650, 0x5963A10, 0x5967F70, 0x59681D0, 0x5968840, 0x5AB7AE0, 0x5AB7BA0, 0x5AD0AA0, 0x5AD68F0,
    0x5B2C010, 0x5B2D7C0, 0x5B3E0B0, 0x5B3E300, 0x5B56D20, 0x5B57090,
)
# GOT slots (R_X86_64_RELATIVE) the runs go through; checked against .rela.dyn.
RELATIVE = {
    0x64DF480: 0x6355830,  # malloc(size)
    0x64DF498: 0x141E264,  # RawVec allocation error handler (align, size; does not return)
    0x64DF4A0: 0x635DE30,  # sized dealloc(ptr, size, flags)
    0x64DF588: 0x635A7A0,  # realloc(ptr, size)
    0x64DF598: 0x6355900,  # calloc(n, size): the byte vector of 0x5821aa0
    0x64E5578: 0x36FB2D0, 0x64E58D0: 0x36F7CD0, 0x64E8640: 0x4F3B0F0, 0x64E8668: 0x4F3B530,
    0x64EB6A0: 0x4E9AD30, 0x64EB950: 0x4EBECA0,  # long sorts of the map decoders
    0x64E6C38: 0x58225C0, 0x64E7F70: 0x5822490,  # varint width readers
}
IMPORTS = {0x64DF508: "memcpy", 0x64DF568: "memmove", 0x64DFB50: "memcmp"}
MALLOC, DEALLOC, REALLOC, AREALLOC, AALLOC, CALLOC = 0x6355830, 0x635DE30, 0x635A7A0, 0x635A790, 0x63577F0, 0x6355900
HANDLE, HANDLE_BOX = 0x141E264, 0x141E251
PANICS = (0x1681E40, 0x1680C10, 0x1680E60, 0x16817E0, 0x1680E80, 0x1686060)
FAKE = {"memcpy": 0xF0001000, "memmove": 0xF0001010, "memcmp": 0xF0001020}
NICHE = 1 << 63
RING = 96  # ring map row: 20-byte key, signature at +0x18
OK = 8
DEC = X.HEAP_BASE + 0x200
RES = X.HEAP_BASE + 0x300
ENC = X.HEAP_BASE + 0x380
SLOT = X.HEAP_BASE + 0x3C0
ARC = X.HEAP_BASE + 0x400   # strong, weak, then the 0xa0-byte value at +0x10
VALUE = ARC + 0x10
INPUT = X.HEAP_BASE + 0x1000
ARENA = X.HEAP_BASE + 0x40000
STEP_LIMIT = 60_000_000
SEEN = set()
SEEN_ENC = set()
FOUND = set()
SLOTS = set()


class NoReturn(Exception):
    pass


class Touched(dict):
    """Discovery only: records which relocated slots the run reads."""
    def __contains__(self, slot):
        hit = dict.__contains__(self, slot)
        if hit:
            SLOTS.add(slot)
        return hit


class Everything(frozenset):
    """Discovery only: every non-hooked call target is target code; the targets are collected."""
    def __new__(cls, hooks):
        obj = super().__new__(cls)
        obj.hooks = hooks
        return obj

    def __contains__(self, target):
        if target in self.hooks or target >= 0xF0000000:
            return False
        FOUND.add(target)
        return True


class Harness:
    def __init__(self, img, patches=None):
        self.m = X.Machine(img, patches)
        self.m.real = frozenset(REAL)
        self.m.step_limit = STEP_LIMIT
        if DISCOVER:
            self.m.memory.statics = Touched(img.relative())
        for slot, target in RELATIVE.items():
            self.m.memory.statics[slot] = target
        for slot, name in IMPORTS.items():
            self.m.memory.statics[slot] = FAKE[name]
        hooks = {MALLOC: self.malloc, DEALLOC: self.dealloc, REALLOC: self.realloc, AREALLOC: self.never,
                 AALLOC: self.never, HANDLE: self.handle_error, HANDLE_BOX: self.handle_alloc_error,
                 FAKE["memcpy"]: self.memcpy, FAKE["memmove"]: self.memcpy, FAKE["memcmp"]: self.memcmp}
        if CALLOC:
            hooks[CALLOC] = self.calloc
        for target in PANICS:
            hooks[target] = self.panic
        self.m.slots.update(hooks)
        if DISCOVER:
            self.m.real = Everything(hooks)

    # allocator doubles -------------------------------------------------------------------------------
    def alloc(self, size):
        self.count += 1
        if self.refuse == self.count:
            self.refuse = None
            return 0
        ptr = self.bump
        self.bump = (self.bump + max(size, 1) + 15) & ~15
        if self.bump > X.HEAP_BASE + X.HEAP_SIZE:
            raise X.Halt("test arena exhausted")
        self.sizes[ptr] = size
        return ptr

    def malloc(self, m):
        size = m.regs[X.RDI]
        self.events.append("malloc(%d)" % size)
        m.regs[X.RAX] = self.alloc(size)

    def calloc(self, m):
        size = m.regs[X.RSI] * m.regs[X.RDI]
        self.events.append("calloc(%d)" % size)
        ptr = self.alloc(size)
        if ptr:
            m.memory.put_bytes(ptr, bytes(size))
        m.regs[X.RAX] = ptr

    def realloc(self, m):
        ptr, size = m.regs[X.RDI], m.regs[X.RSI]
        old = self.sizes.get(ptr)
        if old is None:
            raise X.Halt("realloc of an unknown pointer")
        self.events.append("realloc(%d->%d)" % (old, size))
        new = self.alloc(size)
        if new:
            m.memory.copy(new, ptr, min(old, size))
            del self.sizes[ptr]
        m.regs[X.RAX] = new

    def dealloc(self, m):
        ptr, size = m.regs[X.RDI], m.regs[X.RSI]
        if self.sizes.pop(ptr, None) != size:
            raise X.Halt("dealloc size differs from the allocation")
        self.events.append("dealloc(%d)" % size)

    def never(self, m):
        raise X.Halt("aligned allocation path reached")

    def handle_error(self, m):
        self.events.append("handle_error(%d,%d)" % (m.regs[X.RDI], m.regs[X.RSI]))
        raise NoReturn("handle_error")

    def handle_alloc_error(self, m):
        self.events.append("handle_alloc_error(%d,%d)" % (m.regs[X.RDI], m.regs[X.RSI]))
        raise NoReturn("handle_alloc_error")

    def panic(self, m):
        self.events.append("panic")
        raise NoReturn("panic")

    def memcpy(self, m):
        dst, src, n = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
        if n:
            m.memory.copy(dst, src, n)
        m.regs[X.RAX] = dst

    def memcmp(self, m):
        a = m.memory.bytes_at(m.regs[X.RDI], m.regs[X.RDX])
        b = m.memory.bytes_at(m.regs[X.RSI], m.regs[X.RDX])
        diff = next((x - y for x, y in zip(a, b) if x != y), 0)
        m.regs[X.RAX] = diff & M

    def call(self, entry, args, encode=False):
        self.m.seen = set()
        try:
            self.m.run(entry, args)
        finally:
            SEEN.update(self.m.seen)
            if encode:
                SEEN_ENC.update(self.m.seen)

    # phases ------------------------------------------------------------------------------------------
    def decode(self, name, raw):
        """Run the copy's outer decoder; the value lands at VALUE (inside a fake Arc for enc_a)."""
        m = self.m
        dec = COPIES[name][0]
        if raw:
            m.memory.put_bytes(INPUT, raw)
        if name == "enc_a":
            m.memory.put_bytes(DEC, struct.pack("<QQQQQ", 0, 0, INPUT, len(raw), 0))
            self.call(dec, {X.RDI: VALUE, X.RSI: DEC})
            _, _, ptr, left, _ = struct.unpack("<QQQQQ", m.memory.bytes_at(DEC, 40))
            consumed = len(raw) - left
            if ptr != INPUT + consumed:
                raise X.Halt("cursor pointer and length disagree")
        else:
            self.call(dec, {X.RDI: VALUE, X.RSI: INPUT, X.RDX: len(raw), X.RCX: 0, X.R8: 0})
            consumed = struct.unpack_from("<Q", m.memory.bytes_at(VALUE + 0xA0, 8))[0]
        tag = struct.unpack("<Q", m.memory.bytes_at(VALUE, 8))[0]
        if tag == NICHE + 5:
            raise X.Halt("decoder rejected the input")
        return consumed

    def encode(self, name, mode):
        """mode 'two-pass': the encode_to_vec wrapper; 'grow': the writer alone on an empty Vec."""
        m = self.m
        _, wrapper, _, writer = COPIES[name]
        m.memory.put_bytes(RES, b"\x5a" * 32)
        if mode == "two-pass":
            m.memory.put_bytes(SLOT, struct.pack("<Q", ARC))
            arg = SLOT if name == "enc_a" else VALUE
            self.call(wrapper, {X.RDI: RES, X.RSI: arg, X.RDX: 0, X.RCX: 0}, encode=True)
            tag, cap, ptr, length = struct.unpack("<4Q", m.memory.bytes_at(RES, 32))
        else:
            m.memory.put_bytes(ENC, struct.pack("<5Q", 0, 0, 0, 1, 0))
            self.call(writer, {X.RDI: RES, X.RSI: VALUE, X.RDX: ENC}, encode=True)
            tag = struct.unpack("<Q", m.memory.bytes_at(RES, 8))[0]
            cap, ptr, length = struct.unpack("<3Q", m.memory.bytes_at(ENC + 0x10, 24))
        if tag != OK:
            raise X.Halt("encoder returned error word %#x" % tag)
        if cap and self.sizes.get(ptr) != cap:
            raise X.Halt("vector capacity and allocation disagree")
        return cap, length, m.memory.bytes_at(ptr, length) if length else b""

    def rotate(self, at, by):
        """Move the live rows of the ring map at `at` so that its head is `by`, keeping their order."""
        mem = self.m.memory
        cap, ptr, head, length = struct.unpack("<4Q", mem.bytes_at(at, 32))
        if cap >= NICHE or head != 0 or not 0 <= by < max(cap, 1):
            raise X.Halt("not a ring with head 0, or rotation out of range")
        rows = [mem.bytes_at(ptr + RING * i, RING) for i in range(length)]
        mem.put_bytes(ptr, b"\x5a" * (RING * cap))
        for i, row in enumerate(rows):
            mem.put_bytes(ptr + RING * ((by + i) % cap), row)
        mem.write(at + 0x10, 8, by)

    def run(self, name, raw, mode, refuse, rotate=None):
        """Decode, then encode; `refuse` is the n-th allocation of the encode phase (1-based) or None;
        `rotate` gives the head to move each of the two ring maps to after decoding (None: as decoded)."""
        self.m.memory.reset(0x8000)
        self.events, self.sizes, self.count, self.bump, self.refuse = [], {}, 0, ARENA, None
        consumed = self.decode(name, raw)
        if consumed != len(raw):
            raise X.Halt("decoder left %d bytes" % (len(raw) - consumed))
        if rotate:
            for at, by in zip((VALUE + 0x18, VALUE + 0x38), rotate):
                if by is not None:
                    self.rotate(at, by)
        decode_calls = ";".join(self.events) or "-"
        self.events, self.count, self.refuse = [], 0, refuse
        try:
            cap, length, out = self.encode(name, mode)
            status = "ok"
        except NoReturn as stop:
            status, cap, length, out = "noreturn:%s" % stop, 0, 0, b""
        calls = ";".join(self.events) or "-"
        return status, cap, length, out, decode_calls, calls


# inputs --------------------------------------------------------------------------------------------------
def varint(n):
    if n < 0xFB:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfb" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfc" + struct.pack("<I", n)
    return b"\xfd" + struct.pack("<Q", n)


WIDTHS = (0, 1, 0xFA, 0xFB, 0xFFFF, 0x10000, 0xFFFFFFFF, 1 << 32, M, 0x0123456789ABCDEF)


def signature(idx):
    """Wire bytes of one signature: eight u64 limbs over every varint width, then the recovery byte."""
    if not 0 <= idx <= 0xE4:
        raise ValueError("signature index out of range: %r" % (idx,))
    limbs = [WIDTHS[(idx + k) % len(WIDTHS)] ^ (idx << 8 if k == 7 else 0) for k in range(8)]
    limbs[1] = idx
    return b"".join(varint(x) for x in limbs) + bytes([(0x1B + idx) & 0xFF])


def key_of(kid):
    key = bytearray([0x42] * 20)
    key[19] = kid
    return bytes(key)


FIRST = bytes(range(0x10, 0x30))
LAST = bytes(range(0xA0, 0xC0))


def hash_signatures(nl, nr):
    out, idx = [b"\x00", FIRST], 0
    for n in (nl, nr):
        out.append(varint(n))
        for _ in range(n):
            out.append(signature(idx))
            idx += 1
    out.append(LAST)
    return b"".join(out)


def hash_maps(left, right):
    out, idx = [b"\x01", FIRST], 0
    for kids in (left, right):
        out.append(varint(len(kids)))
        for kid in kids:
            out.append(key_of(kid) + signature(idx))
            idx += 1
    out.append(LAST)
    return b"".join(out)


def hash_fixed(fields):
    out = [b"\x02"]
    for i, (a, b) in enumerate(fields):
        out.append(varint(a) + varint(b) + bytes((i * 0x55 + k * 7) & 0xFF for k in range(2048)))
    return b"".join(out)


def kind0(blob_len, at_98, hash_wire, tag=b"\x00", length=None):
    blob = bytes((0x30 + k * 13) & 0xFF for k in range(blob_len))
    return tag + (length if length is not None else varint(blob_len)) + blob + varint(at_98) + hash_wire


class Lcg:
    def __init__(self, seed):
        self.s = seed

    def next(self, bound):
        self.s = (self.s * 6364136223846793005 + 1442695040888963407) & M
        return (self.s >> 33) % bound


def dup(n, pool, seed):
    g = Lcg(n * 131 + pool * 7 + seed)
    kids = list(range(pool)) + [g.next(pool) for _ in range(n - pool)]
    for i in range(n - 1, 0, -1):
        j = g.next(i + 1)
        kids[i], kids[j] = kids[j], kids[i]
    return kids


def cases():
    out = []
    asc, desc = (lambda n: list(range(n))), (lambda n: list(range(n))[::-1])
    # 1. Unit kinds 2..5 and Kind1 over every varint width of each field.
    for k in (2, 3, 4, 5):
        out.append(("unit", bytes([k])))
    for a, b, c in ((0, 1, 0xFA), (0xFB, 0xFFFF, 0x10000), (0xFFFFFFFF, 1 << 32, M), (M, 0, 0x0123456789ABCDEF)):
        out.append(("kind1", b"\x01" + varint(a) + varint(b) + varint(c)))
    # 2. Kind0 with Signatures: byte-vector lengths across the varint widths, u64 across the widths.
    for blob_len, at_98, (nl, nr) in ((0, 0, (0, 0)), (1, 0xFA, (1, 0)), (0xFA, 0xFB, (0, 1)),
                                      (0xFB, 0xFFFF, (2, 3)), (300, 0x10000, (5, 1)), (7, M, (17, 9)),
                                      (0x10000, 1 << 32, (1, 1))):
        out.append(("signatures", kind0(blob_len, at_98, hash_signatures(nl, nr))))
    # 3. Kind0 with Maps: rings (at most 64 distinct keys) and B-trees, sorted, unsorted and with repeated
    #    keys; the decoders sort and deduplicate, so unsorted or repeated inputs re-encode differently.
    for left, right in (([], []), ([0], []), ([], [0]), ([3, 1, 2, 1], [2, 2]), (desc(21), [5, 4]),
                        (asc(64), desc(65)), (desc(65), asc(64)), (dup(70, 64, 1), dup(80, 65, 2)),
                        (desc(130), dup(100, 66, 3)), (asc(12), asc(12)), (dup(140, 70, 4), desc(160))):
        out.append(("maps", kind0(3, 0x1234, hash_maps(left, right))))
    # 4. Kind0 with Fixed: record fields over the widths.
    out.append(("fixed", kind0(2, 5, hash_fixed(((0, 1), (0xFA, 0xFB), (0x12345678, M))))))
    out.append(("fixed", kind0(0, M, hash_fixed(((M, M), (0, 0), (1 << 32, 0xFFFF))))))
    # 5. Non-minimal varints on the wire (tags, byte-vector length, u64 fields): re-encoded minimally.
    out.append(("noncanonical", b"\xfb\x01\x00" + varint(5) + b"\xfc\x06\x00\x00\x00" + b"\xfd" + struct.pack("<Q", 7)))
    out.append(("noncanonical", b"\xfc\x03\x00\x00\x00"))
    out.append(("noncanonical", kind0(5, 9, b"\xfb\x00\x00" + hash_signatures(1, 0)[1:], tag=b"\xfb\x00\x00",
                                      length=b"\xfd" + struct.pack("<Q", 5))))
    out.append(("noncanonical", kind0(1, 0xFA, b"\xfc\x01\x00\x00\x00" + hash_maps([1, 0], [0])[1:])))
    out.append(("noncanonical", kind0(1, 0, b"\xfb\x02\x00" + hash_fixed(((5, 6), (7, 8), (9, 10)))[1:])))
    return out


REFUSALS = (
    # (case index, mode, n-th allocation of the encode phase)
    (5, "two-pass", 1),    # the exact output buffer of a Kind1 value (16 bytes)
    (12, "two-pass", 1),   # the exact buffer of a Kind0/Signatures value
    (12, "grow", 1),       # the first growth step of the writer
    (12, "grow", 3),       # a later growth step (realloc)
    (20, "grow", 2),       # a maps value
)

ROTATIONS = (
    # (case index, head of the left ring, head of the right ring); None leaves a map as decoded
    (18, 1, None),     # 3-row left ring ([3, 1, 2, 1] deduplicated)
    (18, 2, None),
    (20, 1, None),     # 64-row left ring, right map is a tree
    (20, 63, None),
    (21, None, 32),    # left map is a tree, 64-row right ring
    (24, 5, 11),       # two 12-row rings
    (24, 11, 1),
    (31, 1, None),     # 2-row ring from a non-minimal input
)

HEADER = "copy\tcase\tkind\tmode\trefuse\tinput\tstatus\tcap\tlen\toutput\tdecode_calls\tcalls"


def generate(img, patches=None, safe=False, only=None):
    h = Harness(img, patches)
    lines = []
    jobs = [(i, kind, raw, mode, None, None) for i, (kind, raw) in enumerate(cases())
            for mode in ("two-pass", "grow")]
    all_cases = cases()
    jobs += [(i, all_cases[i][0], all_cases[i][1], mode, n, None) for i, mode, n in REFUSALS]
    jobs += [(i, "rotated(%s,%s)" % ("-" if left is None else left, "-" if right is None else right),
              all_cases[i][1], mode, None, (left, right))
             for i, left, right in ROTATIONS for mode in ("two-pass", "grow")]
    for name in [n for n in COPIES if (only or os.environ.get("ONLY", n)) == n]:
        for i, kind, raw, mode, refuse, rotate in jobs:
            try:
                status, cap, length, out, dcalls, calls = h.run(name, raw, mode, refuse, rotate)
                shown = "-" if not out else ("=input" if out == raw else out.hex())
                lines.append("\t".join((name, str(i), kind, mode, "-" if refuse is None else str(refuse), raw.hex(),
                                        status, str(cap), str(length), shown, dcalls, calls)))
            except (X.Halt, X.EvidenceError, X.Panicked, KeyError) as exc:
                if not safe:
                    raise
                lines.append("halt\t%s\t%d\t%s" % (name, i, exc))
    return lines


MUTANTS = (
    ("enc_a", 0x2CD6AED, 0xC0, 0xC8, "enc_a size pass 0x2cd6aa0: unit-kind counter incq -> decq"),
    ("enc_a", 0x2CD6F67, 0x04, 0x05, "enc_a writer 0x2cd6de0: Kind4 marker byte 4 -> 5"),
    ("enc_b", 0x5820587, 0x04, 0x05, "enc_b writer 0x5820410: Kind4 marker byte 4 -> 5"),
    ("enc_a", 0x231E093, 0x08, 0x04, "enc_a growth 0x231e050: minimum non-zero capacity 8 -> 4"),
    ("enc_b", 0x5963A53, 0x08, 0x04, "enc_b growth 0x5963a10: minimum non-zero capacity 8 -> 4"),
    ("enc_a", 0x27026A2, 0x20, 0x00, "enc_a maps 0x2702610: the right map's ring/tree test reads the left map's word"),
    ("enc_a", 0x2A0131E, 0x00, 0x08, "enc_a Fixed 0x2a01300: first record field read from +0x808 instead of +0x800"),
    ("enc_b", 0x5B3E0CE, 0x00, 0x08, "enc_b Fixed 0x5b3e0b0: first record field read from +0x808 instead of +0x800"),
    ("enc_a", 0x2CD812B, 0x08, 0x10, "enc_a signature 0x2cd80f0: second limb read from +0x10 instead of +0x8"),
    ("enc_a", 0x24E856A, 0x05, 0x04, "enc_a left ring writer 0x24e84c0: end of the wrapped span 96 -> 48 bytes per row"),
    ("enc_b", 0x58271B8, 0x05, 0x04, "enc_b right ring writer 0x5827110: end of the wrapped span 96 -> 48 bytes per row"),
)


def check_bindings(img):
    rel = img.relative()
    for slot, target in RELATIVE.items():
        if rel.get(slot) != target:
            raise X.EvidenceError("GOT slot %#x -> %#x, expected %#x" % (slot, rel.get(slot, 0), target))
    names = {}
    for slot, kind, _, sym in img.relocations():
        if slot in IMPORTS:
            names[slot] = (kind, sym)
    if set(names) != set(IMPORTS) or any(k != 6 for k, _ in names.values()):
        raise X.EvidenceError("import slots are not GLOB_DAT")
    extents = {start: img.exact_fde(start)[1] for start in REAL}
    for _, va, original, _, _ in MUTANTS:
        if img.blob[img.offset(va)] != original:
            raise X.EvidenceError("mutant byte at %#x is not %#x" % (va, original))
    return extents


def coverage(img, seen, seen_enc, extents):
    out = {}
    for start, end in sorted(extents.items()):
        starts = [r.va for r in X.decode_range(img, start, end)]
        hit = sum(1 for va in starts if va in seen)
        enc = sum(1 for va in starts if va in seen_enc)
        out["%#x" % start] = {"range": "%#x..%#x" % (start, end), "instructions": len(starts), "interpreted": hit,
                              "interpreted_in_encode_phase": enc}
    return out


def main():
    img = X.load_image()
    extents = {} if DISCOVER else check_bindings(img)
    lines = generate(img)
    if DISCOVER:
        print("REAL", " ".join("%#x" % t for t in sorted(FOUND)))
        rel = img.relative()
        print("SLOTS", " ".join("%#x:%#x" % (s, rel[s]) for s in sorted(SLOTS) if s not in IMPORTS))
        print(len(lines), "rows")
        (ROOT / "work" / "i3907-enc.tsv").write_text("\n".join([HEADER, *lines]) + "\n")
        return 0
    seen, seen_enc = frozenset(SEEN), frozenset(SEEN_ENC)
    text = "\n".join([HEADER, *lines]) + "\n"
    per = {name: [line.split("\t", 1)[1] for line in lines if line.startswith(name + "\t")] for name in COPIES}
    if per["enc_a"] != per["enc_b"]:
        raise X.EvidenceError("the two encoder copies disagree")
    reference = set(lines)
    controls = []
    for copy, va, original, replacement, label in MUTANTS:
        changed = sum(1 for line in generate(img, {va: replacement}, safe=True, only=copy) if line not in reference)
        if changed == 0:
            raise X.EvidenceError("mutant not detected: %s" % label)
        controls.append({"va": "%#x" % va, "from": "%#04x" % original, "to": "%#04x" % replacement,
                         "label": label, "changed_rows": changed})
    counts = {}
    for line in lines:
        f = line.split("\t")
        key = "%s:%s:%s" % (f[3], f[2], f[6].split(":")[0])
        counts.setdefault(f[0], {}).setdefault(key, 0)
        counts[f[0]][key] += 1
    summary = {
        "target_sha256": X.SHA256,
        "rows": len(lines),
        "copies_agree_rows": len(per["enc_a"]),
        "outcomes": counts,
        "vectors_sha256": hashlib.sha256(text.encode()).hexdigest(),
        "coverage": coverage(img, seen, seen_enc, extents),
        "mutants": controls,
    }
    blob = json.dumps(summary, indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        OUT.write_text(text)
        SUMMARY.write_text(blob)
        print("WROTE %d rows" % len(lines))
        return 0
    if OUT.read_text() != text or SUMMARY.read_text() != blob:
        print("MISMATCH: vectors.tsv or verification.json differs from the target", file=sys.stderr)
        return 1
    print("OK: %d rows from the 2 #115 AbciStreamGreeting encoders run end to end (copies agree on %d of %d); "
          "%d target mutants detected" % (len(lines), len(per["enc_a"]), len(per["enc_a"]), len(controls)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
