#!/usr/bin/env python3
"""RE-011 #3922: emulate the node #115 fee-history per-block entries and next-block tail offline.

Three windows of the pinned ELF are interpreted with the shared offline interpreter
tools/x86_115.py; the node is never executed and nothing touches a network.

* body   0x2a20b22..0x2a20d0f: one block row (stride 0x3e0) pushes base fee, gas-used
         ratio, blob base fee (direct call 0x14258d0) and blob gas-used ratio.
* tail   0x2a21414..0x2a21574: after the loop, the next-block base fee (slot 0x64df860
         -> 0x143e6d0) and next-block blob base fee (slot 0x64df868 -> 0x1426c40, then
         0x14258d0) are pushed for the last row, with base-fee parameters in RCX:R8 / R10:R9.
* helper 0x14258d0 called directly with u128 (factor, numerator, denominator).

Every call runs as target code except four panic entries and three libc imports
(memcpy/memmove/memset, GLOB_DAT slots). The shared decoder lacks `shld r/m64, r64, cl`
(REX.W 0f a5), reached at 0x1437943 inside the wide division 0x1437400; only that form is
decoded locally (re-decoded as the shared `0f ad` row and turned into a left shift), as in
RE-008-node115-advance-round-emulation. tools/x86_115.py is not modified.

    python3 -B research/work-items/RE-011-node115-fee-history-block-entries/verify.py [--write]
"""
import argparse
import hashlib
import math
import random
import struct
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BODY = (0x2A20B22, 0x2A20D0F)
TAIL = (0x2A21414, 0x2A21574)
HELPER = 0x14258D0
FDES = {
    "fee-history future": (0x2A1FD20, 0x2A21C6D),
    "blob fee helper": (0x14258D0, 0x14268DC),
    "wide division": (0x1437400, 0x143986F),
    "next excess blob gas": (0x1426C40, 0x1426DBA),
    "next base fee": (0x143E6D0, 0x143E8FE),
}
SLOTS = {  # RELATIVE slot -> expected target
    0x64DF858: 0x1437400,
    0x64DF860: 0x143E6D0,
    0x64DF868: 0x1426C40,
}
PANIC_SLOTS = {0x64DF6B8: "panic", 0x64DF520: "add-overflow", 0x64DF848: "sub-overflow",
               0x64DF870: "mul-overflow", 0x64DF878: "div-zero"}
IMPORTS = {0x64DF508: "memcpy", 0x64DF568: "memmove", 0x64DF750: "memset"}
GROWTH_SITES = (0x2A20B55, 0x2A20BB4, 0x2A20C69, 0x2A20CED, 0x2A21462, 0x2A21542)
LOCATIONS = {
    0x63F4358: ("z_vendor/alloy-eips/src/eip4844/mod.rs", 491, 5),
    0x63F4668: ("z_vendor/ruint/src/algorithms/mul.rs", 73, 24),
    0x63F4370: ("z_vendor/alloy-eips/src/eip7840.rs", 138, 36),
    0x63F4388: ("z_vendor/alloy-eips/src/eip7840.rs", 126, 9),
    0x63F43A0: ("z_vendor/alloy-eips/src/eip7840.rs", 147, 49),
    0x63F43B8: ("z_vendor/alloy-eips/src/eip7840.rs", 147, 33),
    0x63F43D0: ("z_vendor/alloy-eips/src/eip7840.rs", 149, 13),
    0x63F5490: ("z_vendor/alloy-eips/src/eip1559/helpers.rs", 125, 13),
    0x63F5478: ("z_vendor/alloy-eips/src/eip1559/helpers.rs", 130, 27),
    0x63F5418: ("z_vendor/alloy-eips/src/eip1559/helpers.rs", 139, 23),
    0x63F5448: ("z_vendor/alloy-eips/src/eip1559/helpers.rs", 129, 40),
    0x63F5400: ("z_vendor/alloy-eips/src/eip1559/helpers.rs", 138, 37),
    0x63F5460: ("z_vendor/alloy-eips/src/eip1559/helpers.rs", 129, 21),
    0x63F5430: ("z_vendor/alloy-eips/src/eip1559/helpers.rs", 138, 17),
}
CONSTANTS = {  # address -> little-endian bytes
    0x4590B0: struct.pack("<d", 786432.0),          # blob gas-used ratio divisor
    0x451210: struct.pack("<II", 0x43300000, 0x45300000),  # u64 -> f64 exponent words
    0x450170: struct.pack("<dd", 2.0 ** 52, 2.0 ** 84),     # u64 -> f64 bias pair
}
# (address, op, immediate) of the constant operands of the two call sites and the tail BlobParams.
IMMEDIATES = [
    (0x2A20C3C, "mov", 0x32F0ED), (0x2A21512, "mov", 0x32F0ED), (0x2A214B1, "mov", 0x32F0ED),
    (0x2A2148D, "mov", 3), (0x2A21499, "mov", 6), (0x2A214A5, "mov", 0), (0x2A214BD, "mov", 0),
    (0x2A214C9, "mov", 1), (0x2A214D5, "mov", 6), (0x2A214E1, "mov", 0),
    (0x2A20B12, "add", 0x3E0), (0x2A212C9, "add", -0x3E0), (0x1425B44, "mov", 1),
]
DIRECT_CALLS = {0x2A20C49: 0x14258D0, 0x2A2151F: 0x14258D0, 0x1426CDD: 0x14258D0}
INDIRECT_CALLS = {0x142638B: 0x64DF858, 0x1426842: 0x64DF858, 0x2A2143A: 0x64DF860, 0x2A214F8: 0x64DF868}
ROW = 0x3E0
FRAME = x.STACK_TOP - 0x4000
U64, U128, U512 = (1 << 64) - 1, (1 << 128) - 1, (1 << 512) - 1
SENTINEL = 0xDEAD0000
HDR = x.HEAP_BASE + 0x1000
ST = x.HEAP_BASE + 0x3000
VECTORS = {  # future offset of (cap, ptr, len) -> (buffer, element size)
    0xC8: (x.HEAP_BASE + 0x4000, 16),   # baseFeePerGas (u128)
    0xE0: (x.HEAP_BASE + 0x5000, 8),    # gasUsedRatio (f64)
    0xF8: (x.HEAP_BASE + 0x6000, 16),   # baseFeePerBlobGas (u128)
    0x110: (x.HEAP_BASE + 0x7000, 8),   # blobGasUsedRatio (f64)
}
FILLS = (0x5A, 0xC3)
SHARED_DECODE = x.decode
LOCAL_SITES = {}


def decode_local(read, va, shld_as=None):
    """Shared decoder, plus `shld r/m64, r64, cl` (REX.W 0f a5) decoded locally."""
    try:
        return SHARED_DECODE(read, va)
    except x.EvidenceError:
        raw = bytes(read(va, 16))
    rex = raw[0] if 0x40 <= raw[0] <= 0x4F else 0
    p = 1 if rex else 0
    if not (rex & 8 and raw[p] == 0x0F and raw[p + 1] == 0xA5):
        raise x.EvidenceError("undecodable form at %#x: %s" % (va, raw[:6].hex()))
    sub = raw[:p + 1] + bytes([0xAD]) + raw[p + 2:]
    row = SHARED_DECODE(lambda at, count: sub[at - va:at - va + count], va)
    assert row.op == "shrd" and row.target is None and row.width == 8, hex(va)
    row.op = shld_as or "shld"
    LOCAL_SITES[va] = (raw[:row.size].hex(), row.op, repr(row.a), repr(row.b))
    return row


def le(value, size):
    return (value & ((1 << (8 * size)) - 1)).to_bytes(size, "little")


def f64_bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def strip(path):
    for marker in ("z_vendor/", "z_forks/"):
        if marker in path:
            return path[path.index(marker):]
    return path


class Emulator:
    """One interpreter configuration: optional code patches, data overrides and shld decode."""

    def __init__(self, image, patches=None, statics=None, shld_as=None):
        self.image, self.shld_as = image, shld_as
        m = self.machine = x.Machine(image, patches or {})
        relative = image.relative()
        got = image.named[".got"]
        # .got holds zero in the file; serve each R_X86_64_RELATIVE slot its link-time value.
        m.memory.statics.update({slot: value for slot, value in relative.items()
                                 if got["address"] <= slot < got["address"] + got["size"]})
        hooks = {}
        for slot, label in PANIC_SLOTS.items():
            hooks[relative[slot]] = self.panic_hook(label)
        for index, (slot, label) in enumerate(IMPORTS.items()):
            mark = 0xFEED0000 + 0x100 * index  # unmapped marker served from the import slot
            m.memory.statics[slot] = mark
            hooks[mark] = self.memset if label == "memset" else self.memcpy
        m.memory.statics.update(statics or {})
        m.slots, m.calls = dict(hooks), {}
        hooked = frozenset(hooks)

        class Native:
            """Every target runs as target code unless it is a hooked panic entry or import."""

            def __contains__(self, va):
                return va not in hooked

        m.real = Native()

    def panic_hook(self, label):
        def hook(m):
            raise x.Panicked((label, m.regs[x.RDI], m.regs[x.RDX]))
        return hook

    def memcpy(self, m):
        dst, src, count = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        if count:
            m.memory.put_bytes(dst, m.memory.bytes_at(src, count))
        m.regs[x.RAX] = dst

    def memset(self, m):
        dst, value, count = m.regs[x.RDI], m.regs[x.RSI] & 0xFF, m.regs[x.RDX]
        if count:
            m.memory.put_bytes(dst, bytes([value]) * count)
        m.regs[x.RAX] = dst

    def execute(self, start, stop, limit=4_000_000):
        m = self.machine
        pc, steps = start, 0
        while pc != stop:
            steps += 1
            if steps > limit:
                raise x.Halt("step limit")
            row = m.cache.get(pc)
            if row is None:
                row = decode_local(m.read_code, pc, self.shld_as)
                m.cache[pc] = row
            m.seen.add(pc)
            try:
                pc = m.step(row)
            except x.Panicked as stop_info:
                label, first, location = stop_info.args[0]
                # Panic entries take the Location in RDX (core::panicking::panic) or RDI (panic_const_*).
                location = location if label == "panic" else first
                return {"outcome": "panic", "label": label, "site": row.va, "location": location, "steps": steps}
        return {"outcome": "ok", "steps": steps}

    def fresh(self):
        m = self.machine
        m.memory.reset(x.HEAP_SIZE)
        m.regs = [x.POISON] * 16
        m.xmm = [x.POISON | x.POISON << 64] * 16
        m.unsupported_flags = {"cf", "of", "zf", "sf", "pf"}
        m.regs[x.RSP] = FRAME
        return m

    def put_header(self, case, fill):
        memory = self.machine.memory
        memory.put_bytes(HDR, bytes([fill]) * ROW)
        for offset, value in ((0x00, case["base"]), (0x10, case["blob_used"]), (0x20, case["excess"])):
            memory.write(HDR + offset, 8, 0 if value is None else 1)  # Option<u64> tag word; payload keeps the fill
            if value is not None:
                memory.write(HDR + offset + 8, 8, value)
        memory.write(HDR + 0x228, 8, case["limit"])
        memory.write(HDR + 0x230, 8, case["used"])

    def put_future(self, fill):
        memory = self.machine.memory
        memory.put_bytes(ST, bytes([fill]) * 0x300)
        for offset, (buffer, _) in VECTORS.items():
            memory.write(ST + offset, 8, 4)          # capacity above the pushes: growth is not reached
            memory.write(ST + offset + 8, 8, buffer)
            memory.write(ST + offset + 16, 8, 0)

    def pushed(self):
        memory, out = self.machine.memory, {}
        for offset, (buffer, size) in VECTORS.items():
            count = memory.read(ST + offset + 16, 8)
            out[offset] = [memory.read(buffer + size * i, size) for i in range(count)]
        return out

    def body(self, case, fill=FILLS[0]):
        m = self.fresh()
        self.put_header(case, fill)
        self.put_future(fill)
        m.regs[x.R15], m.regs[x.R13], m.regs[x.R12] = HDR, ST, HDR + 0x10 * ROW
        result = self.execute(*BODY)
        if result["outcome"] == "ok":
            assert m.memory.read(FRAME + 0x48, 8) == HDR and m.regs[x.R15] == HDR
            result["pushed"] = self.pushed()
        return result

    def tail(self, case, fill=FILLS[0]):
        m = self.fresh()
        self.put_header(case, fill)
        self.put_future(fill)
        den, ela = case["den"], case["ela"]
        m.regs[x.RBP], m.regs[x.R12], m.regs[x.R13] = HDR, HDR + ROW, ST
        m.regs[x.RCX], m.regs[x.R8] = den & U64, den >> 64
        m.regs[x.R10], m.regs[x.R9] = ela & U64, ela >> 64
        result = self.execute(*TAIL)
        if result["outcome"] == "ok":
            assert m.regs[x.RSP] == FRAME
            result["pushed"] = self.pushed()
        return result

    def helper(self, case):
        m = self.fresh()
        saved = {reg: 0x1111111111111100 + reg for reg in x.CALLEE_SAVED if reg != x.RSP}
        for reg, value in saved.items():
            m.regs[reg] = value
        # u128 arguments: factor in RDI:RSI, numerator in RDX:RCX, denominator in R8:R9 (low:high).
        for low, high, value in ((x.RDI, x.RSI, case["factor"]), (x.RDX, x.RCX, case["numerator"]),
                                 (x.R8, x.R9, case["denominator"])):
            m.regs[low], m.regs[high] = value & U64, value >> 64
        m.push(SENTINEL)
        result = self.execute(HELPER, SENTINEL)
        if result["outcome"] == "ok":
            assert m.regs[x.RSP] == FRAME, "unbalanced stack"
            assert all(m.regs[reg] == value for reg, value in saved.items()), "callee-saved register changed"
            result["value"] = m.regs[x.RAX] | m.regs[x.RDX] << 64
        return result


def static_facts(image):
    facts = []
    read = lambda va, n: image.blob[image.offset(va):image.offset(va) + n]  # noqa: E731
    for label, (start, end) in FDES.items():
        assert image.exact_fde(start) == (start, end), (label, hex(start))
        facts.append(f"fde {label} {start:#x}..{end:#x}")
    relative = image.relative()
    for slot, target in SLOTS.items():
        assert relative[slot] == target, hex(slot)
        facts.append(f"slot {slot:#x} -> {target:#x}")
    for slot, label in PANIC_SLOTS.items():
        image.fde(relative[slot])
        facts.append(f"slot {slot:#x} {label} -> {relative[slot]:#x}")
    dynsym, dynstr = image.named[".dynsym"], image.named[".dynstr"]
    imports = {slot: (kind, symbol) for slot, kind, _, symbol in image.relocations() if slot in IMPORTS}
    for slot, label in IMPORTS.items():
        kind, symbol = imports[slot]
        name_at = struct.unpack_from("<I", image.blob, dynsym["offset"] + 24 * symbol)[0]
        name = image.blob[dynstr["offset"] + name_at:].split(b"\0", 1)[0].decode()
        assert kind == 6 and name == label and slot not in relative, (hex(slot), kind, name)
        facts.append(f"import {slot:#x} GLOB_DAT {name}")
    for slot, expected in LOCATIONS.items():
        path, line, column = image.location(slot, relative)
        assert (strip(path), line, column) == expected, (hex(slot), path, line, column)
        facts.append(f"location {slot:#x} {expected[0]}:{expected[1]}:{expected[2]}")
    for va, raw in CONSTANTS.items():
        assert bytes(read(va, len(raw))) == raw, hex(va)
        facts.append(f"constant {va:#x} {raw.hex()}")
    for va, op, value in IMMEDIATES:
        row = x.decode(read, va)
        immediate = row.b[1] if row.b and row.b[0] == "i" else None
        assert row.op == op and immediate == value, (hex(va), row.op, row.b)
        facts.append(f"immediate {va:#x} {op} {value:#x}")
    for site, target in DIRECT_CALLS.items():
        row = x.decode(read, site)
        assert row.op == "call" and row.target == target, hex(site)
        facts.append(f"call {site:#x} -> {target:#x}")
    for site, slot in INDIRECT_CALLS.items():
        row = x.decode(read, site)
        assert row.op == "calli" and row.a[0] == "m" and row.a[4] == slot, hex(site)
        facts.append(f"call {site:#x} -> [{slot:#x}]")
    return facts


# -- reference model (Python integers) used only to cross-check the interpreted helper ---------
def fake_exponential_reference(factor, numerator, denominator):
    """alloy-style Taylor series with 512-bit checked steps; any overflow returns u128::MAX.

    The interpreted helper equals this series for the numerator's low qword: its 512-bit
    numerator is built from that qword alone (0x1425c28..0x1425c38) and the high qword only
    joins the zero test at 0x1425df7. All three callers zero that qword (0x2a20c44, 0x2a2151a,
    0x1426cdb), so the callers' domain is a u64 numerator. Callers of this reference pass
    `numerator & U64`; `main` counts the wide cases where the full u128 series differs.
    """
    if denominator == 0:
        return None
    i, output, accum = 1, 0, factor * denominator
    while accum:
        output += accum
        product, divisor = accum * numerator, denominator * i
        if output > U512 or product > U512 or divisor > U512:
            return U128
        accum = product // divisor
        i += 1
    return min(output // denominator, U128)


# -- deterministic cases ---------------------------------------------------------------------
def header(name, base, used, limit, blob_used, excess, den=None, ela=None):
    case = dict(name=name, base=base, used=used, limit=limit, blob_used=blob_used, excess=excess)
    if den is not None:
        case.update(den=den, ela=ela)
    return case


FRACTION = 3338477
SATURATION_EXCESS = 296_100_000  # about 88.7 * 3338477, where e^x crosses 2^128


def body_cases(rng, count):
    cases = [
        header("all-none", None, 0, 0, None, None),
        header("zero-limit-zero-used", 5, 0, 0, None, None),
        header("zero-limit-used", 5, 7, 0, None, None),
        header("used-above-limit", 5, 31, 30, None, None),
        header("half", 5, 10, 20, None, None),
        header("third", 1, 1, 3, 0, 0),
        header("hyperevm-small", 100_000_000, 1_500_000, 2_000_000, None, None),
        header("hyperevm-big", 300_000_000, 15_000_000, 30_000_000, None, None),
        header("rounding-2^53+1", 7, (1 << 53) + 1, (1 << 53) + 3, None, None),
        header("rounding-u64-max", 7, U64, U64 - 1, None, None),
        header("u64-max-ratio", U64, U64, 1, U64, U64),
        header("blob-used-zero", 9, 1, 2, 0, None),
        header("blob-used-one-blob", 9, 1, 2, 131072, None),
        header("blob-used-max", 9, 1, 2, 786432, None),
        header("blob-used-above-max", 9, 1, 2, 786433 * 1000, None),
        header("blob-used-u64-max", 9, 1, 2, U64, None),
        header("excess-zero", 9, 1, 2, None, 0),
        header("excess-target", 9, 1, 2, None, 393216),
        header("excess-fraction", 9, 1, 2, None, FRACTION),
        header("excess-fraction-minus-1", 9, 1, 2, None, FRACTION - 1),
        header("excess-10x", 9, 1, 2, None, 10 * FRACTION),
        header("excess-near-saturation", 9, 1, 2, None, SATURATION_EXCESS - 400_000),
        header("excess-saturated", 9, 1, 2, None, SATURATION_EXCESS + 400_000),
        header("excess-2^40", 9, 1, 2, None, 1 << 40),
        header("excess-u64-max", 9, 1, 2, None, U64),
        header("base-zero-some", 0, 1, 2, 1, 1),
    ]
    used_pool = [0, 1, 21000, 1 << 32, (1 << 53) - 1, 1 << 53, (1 << 53) + 1, U64 - 1, U64]
    for index in range(count):
        base = None if rng.random() < 0.15 else rng.choice((0, 1, 7, 10 ** 8, 10 ** 9, 1 << 32, U64,
                                                             rng.getrandbits(rng.choice((16, 40, 64)))))
        limit = rng.choice((0, 1, 2_000_000, 30_000_000, rng.getrandbits(rng.choice((8, 32, 54, 64))),
                            rng.choice(used_pool)))
        used = rng.choice((0, limit, limit // 2, max(limit - 1, 0), limit + 1 if limit < U64 else limit,
                           rng.getrandbits(rng.choice((8, 32, 54, 64))), rng.choice(used_pool)))
        blob_used = None if rng.random() < 0.3 else rng.choice((0, 131072 * rng.randrange(0, 7),
                                                                 rng.getrandbits(rng.choice((10, 20, 40, 64)))))
        if rng.random() < 0.3:
            excess = None
        else:
            excess = rng.choice((0, rng.randrange(0, 40 * FRACTION), rng.randrange(80 * FRACTION, 95 * FRACTION),
                                 rng.getrandbits(rng.choice((16, 24, 34))), rng.getrandbits(64)))
        cases.append(header(f"body-{index}", base, used, limit, blob_used, excess))
    return cases


PARAMS = [(8, 2), (8, 1), (50, 2), (250, 2), (1, 1), (0, 2), (8, 0), (0, 0), (8, 1 << 64),
          ((1 << 127) + 3, 2), (8, U128), (U128, 1)]


def tail_cases(rng, count):
    cases = [
        header("base-none", None, 10, 20, 131072, 0, 8, 2),
        header("base-none-blob", None, 10, 20, 786432, 10 * FRACTION, 8, 2),
        header("equal-target", 100, 15, 30, None, None, 8, 2),
        header("above-target", 100, 30, 30, None, None, 8, 2),
        header("below-target", 100, 0, 30, None, None, 8, 2),
        header("min-increase", 100, 16, 30, None, None, 8, 2),
        header("hyperevm-big", 300_000_000, 15_000_001, 30_000_000, None, None, 8, 2),
        header("target-zero", 100, 1, 1, None, None, 8, 2),
        header("limit-below-elasticity", 100, 5, 7, None, None, 8, 8),
        header("zero-denominator", 100, 30, 30, None, None, 0, 2),
        header("zero-elasticity", 100, 30, 30, None, None, 8, 0),
        header("wide-elasticity", 100, 30, U64, None, None, 8, 1 << 64),
        header("increase-truncated", U64 - 5, U64, U64, None, None, 1, U128),
        header("increase-overflow", U64, U64, U64 // 2 * 2, None, None, 8, 2),
        header("decrease-wide-quotient", U64, 0, U64, None, None, 1, 1),
        header("mul-overflow-increase", 5, U64, U64 - 2, None, None, (1 << 127) + 3, 2),
        header("mul-overflow-decrease", 5, 0, U64 - 2, None, None, (1 << 127) + 3, 2),
        header("blob-under-target", 100, 15, 30, 131072, 131072, 8, 2),
        header("blob-at-target", 100, 15, 30, 131072, 262144, 8, 2),
        header("blob-over-target", 100, 15, 30, 786432, 10 * FRACTION, 8, 2),
        header("blob-used-none", 100, 15, 30, None, 10 * FRACTION, 8, 2),
        header("excess-none", 100, 15, 30, 786432, None, 8, 2),
        header("excess-add-overflow", 100, 15, 30, 2, U64 - 1, 8, 2),
        header("excess-add-max", 100, 15, 30, 1, U64 - 1, 8, 2),
        header("blob-saturated", 100, 15, 30, 786432, SATURATION_EXCESS + 10 ** 6, 8, 2),
    ]
    for index in range(count):
        base = None if rng.random() < 0.15 else rng.choice((0, 1, 100, 10 ** 8, 10 ** 9, U64, U64 - 1,
                                                             rng.getrandbits(rng.choice((16, 40, 64)))))
        limit = rng.choice((0, 1, 2, 3, 30, 2_000_000, 30_000_000, U64, rng.getrandbits(rng.choice((8, 32, 64)))))
        target = limit // 2
        used = rng.choice((0, target, target + 1, max(target - 1, 0), limit, rng.getrandbits(rng.choice((8, 32, 64)))))
        blob_used = None if rng.random() < 0.25 else rng.choice((0, 131072 * rng.randrange(0, 7),
                                                                  rng.getrandbits(rng.choice((10, 20, 64)))))
        excess = None if rng.random() < 0.25 else rng.choice((0, 393216, rng.randrange(0, 40 * FRACTION),
                                                               rng.getrandbits(rng.choice((16, 24, 64)))))
        den, ela = rng.choice(PARAMS) if rng.random() < 0.7 else (rng.getrandbits(rng.choice((4, 64, 128))),
                                                                  rng.getrandbits(rng.choice((2, 4, 64, 128))))
        cases.append(header(f"tail-{index}", base, used, limit, blob_used, excess, den, ela))
    return cases


def helper_cases(rng, count):
    cases = [
        ("zero-factor", 0, 5, 7), ("zero-numerator", 3, 0, 7), ("one-one-one", 1, 1, 1),
        ("cancun-zero", 1, 0, FRACTION), ("cancun-one", 1, FRACTION, FRACTION),
        ("cancun-near-saturation", 1, SATURATION_EXCESS - 400_000, FRACTION),
        ("cancun-saturated", 1, SATURATION_EXCESS + 400_000, FRACTION),
        ("u128-wide-steps", 1, 1 << 70, 1 << 70), ("u128-wide-steps-2x", 3, 1 << 71, 1 << 70),
        ("factor-u128-max", U128, 1, U128), ("all-u128-max", U128, U128, U128),
        ("numerator-u128-max", 1, U128, 1), ("denominator-u128-max", 1, 1, U128),
        ("prague-fraction", 1, 10 ** 7, 5007716), ("min-fee-ten", 10, 10 ** 7, FRACTION),
        ("factor-2^64", 1 << 64, 1 << 64, 1 << 64), ("x-300", 1, 300 * 1000, 1000),
        ("zero-denominator", 1, 5, 0), ("zero-everything", 0, 0, 0),
    ]
    out = [dict(name=name, factor=f, numerator=n, denominator=d) for name, f, n, d in cases]
    for index in range(count):
        factor = rng.choice((0, 1, 2, 10, rng.getrandbits(rng.choice((8, 64, 128)))))
        if rng.random() < 0.25:  # wide numerator, outside the callers' domain
            denominator = max(1, rng.getrandbits(rng.choice((8, 40, 64, 100, 128))))
            numerator = rng.getrandbits(rng.choice((65, 80, 128))) | 1 << 64
        else:
            width = rng.choice((8, 22, 40, 60, 100, 128))
            denominator = max(1, rng.getrandbits(width))
            ratio = rng.choice((0, 1, 2, 10, 50, 88, 89, 120, 400))
            numerator = min(U64, denominator * ratio + rng.getrandbits(max(1, min(width, 64) - 3)))
        out.append(dict(name=f"helper-{index}", factor=factor, numerator=numerator, denominator=denominator))
    return out


def all_cases(counts):
    rng = random.Random(0x115B)
    return (body_cases(rng, counts[0]), tail_cases(rng, counts[1]), helper_cases(rng, counts[2]))


# -- serialisation ---------------------------------------------------------------------------
HEADER = (
    "# RE-011 node #115 fee-history per-block entries (body 0x2a20b22..0x2a20d0f), next-block tail\n"
    "# (0x2a21414..0x2a21574) and blob fee helper 0x14258d0, interpreted with tools/x86_115.py.\n"
    "# Values are hex; '-' is None. Columns per kind:\n"
    "# body\tname\tbase_fee\tgas_used\tgas_limit\tblob_gas_used\texcess_blob_gas\tbase_fee_push\tgas_ratio_bits"
    "\tblob_fee_push\tblob_ratio_bits\n"
    "# tail\tname\tbase_fee\tgas_used\tgas_limit\tblob_gas_used\texcess_blob_gas\tmax_change_denominator"
    "\telasticity\toutcome\tnext_base_fee_push\tnext_blob_fee_push\n"
    "# helper\tname\tfactor\tnumerator\tdenominator\toutcome\tvalue\n"
    "# A panic outcome is panic:<entry>:<call site>:<file>:<line>:<column>.\n"
)


def opt(value):
    return "-" if value is None else f"{value:x}"


def panic_text(result):
    file, line, column = LOCATIONS.get(result["location"], ("?", 0, 0))
    return f"panic:{result['label']}:{result['site']:x}:{file}:{line}:{column}"


def body_line(case, result):
    head = ["body", case["name"], opt(case["base"]), f"{case['used']:x}", f"{case['limit']:x}",
            opt(case["blob_used"]), opt(case["excess"])]
    pushed = result["pushed"]
    return "\t".join(head + [f"{v[0]:x}" for v in (pushed[0xC8], pushed[0xE0], pushed[0xF8], pushed[0x110])])


def tail_line(case, result):
    head = ["tail", case["name"], opt(case["base"]), f"{case['used']:x}", f"{case['limit']:x}",
            opt(case["blob_used"]), opt(case["excess"]), f"{case['den']:x}", f"{case['ela']:x}"]
    if result["outcome"] == "panic":
        return "\t".join(head + [panic_text(result), "-", "-"])
    pushed = result["pushed"]
    return "\t".join(head + ["ok", f"{pushed[0xC8][0]:x}", f"{pushed[0xF8][0]:x}"])


def helper_line(case, result):
    head = ["helper", case["name"], f"{case['factor']:x}", f"{case['numerator']:x}", f"{case['denominator']:x}"]
    if result["outcome"] == "panic":
        return "\t".join(head + [panic_text(result), "-"])
    return "\t".join(head + ["ok", f"{result['value']:x}"])


def outcome(kind, result):
    if result["outcome"] == "panic":
        return ("panic", result["label"], result["site"])
    if result["outcome"] == "halt":
        return ("halt", result["reason"])
    if kind == "helper":
        return ("ok", result["value"])
    return ("ok",) + tuple(tuple(v) for _, v in sorted(result["pushed"].items()))


def run(emulator, kind, case, fill=FILLS[0]):
    try:
        if kind == "body":
            return emulator.body(case, fill)
        if kind == "tail":
            return emulator.tail(case, fill)
        return emulator.helper(case)
    except x.Halt as halt:
        return {"outcome": "halt", "reason": str(halt)}


# -- negative controls: each must change at least one interpreted outcome --------------------
CONTROLS = [
    ("ratio-numerator-from-limit", "gas ratio reads +0x228 for the numerator", "body", {0x2A20B85: 0x28}, {}, None),
    ("blob-divisor-393216", "blob ratio divides by 393216.0", "body", {}, {0x4590B0: f64_bits(393216.0)}, None),
    ("fraction-plus-one", "per-block blob fee uses update fraction 3338478", "body", {0x2A20C3E: 0xEE}, {}, None),
    ("excess-tag-zero", "blob fee computed when the excess tag is 0", "body", {0x2A20C1F: 0x00}, {}, None),
    ("blob-used-tag-ignored", "blob ratio kept when blob_gas_used is None", "body", {0x2A20CC9: 0xEB}, {}, None),
    ("tail-target-four", "next excess uses a four-blob target", "tail", {0x2A21495: 0x04}, {}, None),
    ("tail-cmove", "next base fee kept only when the base-fee tag byte is zero", "tail", {0x2A2144B: 0x44}, {}, None),
    ("helper-counter-from-2", "the loop counter stored at 0x1425b49 starts at 2", "helper", {0x1425B45: 0x02}, {}, None),
    ("shld-as-shrd", "the local 0f a5 form executed as a right shift", "helper", {}, {}, "shrd"),
]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="rewrite vectors.tsv instead of checking it")
    parser.add_argument("--counts", type=int, nargs=3, default=(240, 200, 100))
    args = parser.parse_args()
    blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    digest = hashlib.sha256(blob).hexdigest()
    assert digest == SHA256, digest
    print("target", SHA256, len(blob), "bytes; python", sys.version.split()[0])
    for tool in ("x86_115.py", "elf_index.py", "fde_extents.py"):
        print("tool", tool, hashlib.sha256((ROOT / "tools" / tool).read_bytes()).hexdigest())
    image = x.Image(blob)
    for fact in static_facts(image):
        print(fact)
    body, tail, helper = all_cases(args.counts)
    base = Emulator(image)
    lines, reference, steps, wide = [], [], 0, []
    for kind, cases, line in (("body", body, body_line), ("tail", tail, tail_line), ("helper", helper, helper_line)):
        for case in cases:
            result = run(base, kind, case)
            assert result["outcome"] != "halt", (case["name"], result)
            if kind in ("body", "tail"):
                assert result["outcome"] == "panic" or all(len(v) == (1 if kind == "body" or off in (0xC8, 0xF8) else 0)
                                                           for off, v in result["pushed"].items()), case["name"]
                other = run(base, kind, case, FILLS[1])
                assert outcome(kind, other) == outcome(kind, result), ("fill dependence", case["name"])
            else:
                expected = fake_exponential_reference(case["factor"], case["numerator"] & U64, case["denominator"])
                got = None if result["outcome"] == "panic" else result["value"]
                assert got == expected, (case["name"], got, expected)
                if case["numerator"] > U64:
                    wide.append(got != fake_exponential_reference(case["factor"], case["numerator"], case["denominator"]))
            steps += result["steps"]
            lines.append(line(case, result))
            reference.append((kind, case, outcome(kind, result)))
    text = HEADER + "".join(entry + "\n" for entry in lines)
    path = PACKET / "vectors.tsv"
    if args.write:
        path.write_text(text, encoding="utf-8")
    elif path.read_text(encoding="utf-8") != text:
        raise SystemExit("vectors.tsv differs from the emulation")
    counts = {}
    for kind, _, result in reference:
        key = (kind, result[0] if result[0] != "panic" else f"panic {result[1]} {result[2]:#x}")
        counts[key] = counts.get(key, 0) + 1
    print("cases", len(reference), " ".join(f"{k[0]}/{k[1]}={v}" for k, v in sorted(counts.items())))
    print(f"emulated instructions {steps}; distinct addresses {len(base.machine.seen)}")
    print("local decode", " ".join(f"{va:#x}:{raw}" for va, (raw, *_rest) in sorted(LOCAL_SITES.items())))
    unreached = [hex(va) for va in GROWTH_SITES if va in base.machine.seen]
    assert not unreached, unreached
    for va in (0x2A20C49, 0x2A2143A, 0x2A2151F, 0x1426CDD, 0x142638B, 0x1426842, 0x1437943, 0x1426822):
        assert va in base.machine.seen, hex(va)
    print("fill independence: every body/tail outcome equal under fills", " and ".join(f"{f:#04x}" for f in FILLS))
    print("helper: all", len(helper), "interpreted results equal the 512-bit checked series of the numerator's low"
          " qword;", len(wide), "cases have a numerator >= 2^64, of which", sum(wide),
          "differ from the series of the full u128 numerator")
    print("vectors.tsv", hashlib.sha256(text.encode()).hexdigest(), "(written)" if args.write else "(matches)")
    for name, meaning, kind, patches, statics, shld_as in CONTROLS:
        emulator = Emulator(image, patches, statics, shld_as)
        changed = None
        for _, case, expected in (r for r in reference if r[0] == kind):
            result = run(emulator, kind, case)
            if outcome(kind, result) != expected:
                changed = (case["name"], outcome(kind, result)[:2], expected[:2])
                break
        assert changed, name
        print(f"control {name} ({meaning}): first differing case {changed[0]}")


if __name__ == "__main__":
    main()
