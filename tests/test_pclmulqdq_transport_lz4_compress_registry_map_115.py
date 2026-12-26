#!/usr/bin/env python3
"""PCLMULQDQ (66 0F 3A 44 /r ib) in node #115 evaluators.

Intel SDM: PCLMULQDQ forms the carryless (GF(2) polynomial) product
of the 64-bit half of the destination imm8[0] selects and the
64-bit half of the source imm8[4] selects, writing the full
128-bit product to the destination; the flags are not affected.
Both tools decoded the sibling SQRTPS/PD (0F 51) but refused
66 0f 3a 44 ca 00 (pclmullqlqdq %xmm2,%xmm1) as undecodable.
Bare, F2 and F3 0F 3A forms and other 0F 3A opcodes stay refused.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for _name in ("elf_index", "fde_extents"):
    _m = types.ModuleType(_name)
    _m.sections = _m.eh_frame_records = None
    sys.modules.setdefault(_name, _m)
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


TOOLS = (load("transport_lz4_compress_115"), load("transport_registry_map_115"))
DEST = 0x8000000000000000_0000000000000003
SRC = 0x0000000000000005_0000000000000007


def clmul(left, right):
    product = 0
    while right:
        if right & 1:
            product ^= left
        left <<= 1
        right >>= 1
    return product


class FakeImage:
    def __init__(self, code):
        self.blob = code

    def offset(self, va):
        return va - 0x1000


def run(mod, hexcode, xmm=None, regs=None, mem=None):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    mach = mod.Machine(FakeImage(code))
    for index, value in (xmm or {}).items():
        mach.xmm[index] = value
    for index, value in (regs or {}).items():
        mach.regs[index] = value
    for addr, value in (mem or {}).items():
        mach.memory.write(addr, 16, value)
    row = mod.decode(mach.read_code, 0x1000)
    return mach, mach.step(row)


class Pclmulqdq(unittest.TestCase):
    def test_half_selectors(self):
        for mod in TOOLS:
            for imm in (0x00, 0x01, 0x10, 0x11, 0xFF):
                mach, nxt = run(mod, "660f3a44ca%02x" % imm,
                                xmm={1: DEST, 2: SRC})
                self.assertEqual(nxt, 0x1006)
                left = DEST >> (64 if imm & 1 else 0) & (1 << 64) - 1
                right = SRC >> (64 if imm & 0x10 else 0) & (1 << 64) - 1
                self.assertEqual(mach.xmm[1], clmul(left, right))
                self.assertEqual(mach.xmm[2], SRC)
            # Low halves 3 x 7 carryless is 9, not the integer 21.
            mach, _ = run(mod, "660f3a44ca00", xmm={1: DEST, 2: SRC})
            self.assertEqual(mach.xmm[1], 9)
            # High halves (1<<63) x 5 set bits 65 and 63 only.
            mach, _ = run(mod, "660f3a44ca11", xmm={1: DEST, 2: SRC})
            self.assertEqual(mach.xmm[1], (1 << 65) | (1 << 63))

    def test_memory_source_rex_and_flags(self):
        for mod in TOOLS:
            heap = mod.HEAP_BASE + 0x1000
            mach, nxt = run(mod, "660f3a440a11", xmm={1: DEST},
                            regs={2: heap}, mem={heap: SRC})
            self.assertEqual(nxt, 0x1006)
            self.assertEqual(mach.xmm[1], (1 << 65) | (1 << 63))
            # REX.R extends the destination, REX.B the source.
            mach, nxt = run(mod, "66440f3a44ca00", xmm={9: DEST, 2: SRC})
            self.assertEqual(nxt, 0x1007)
            self.assertEqual(mach.xmm[9], 9)
            mach, _ = run(mod, "66410f3a44d000", xmm={2: DEST, 8: SRC})
            self.assertEqual(mach.xmm[2], 9)
            # Flags are not affected.
            mach, _ = run(mod, "660f3a44ca00", xmm={1: DEST, 2: SRC})
            self.assertFalse(mach.cf or mach.zf or mach.sf or mach.of or mach.pf)

    def test_regressions_and_refusals(self):
        for mod in TOOLS:
            # Sibling sqrtpd still decodes and executes.
            mach, nxt = run(mod, "660f51ca",
                            xmm={1: 0, 2: 0x4010000000000000_3FF0000000000000})
            self.assertEqual(nxt, 0x1004)
            self.assertEqual(mach.xmm[1],
                             0x4000000000000000_3FF0000000000000)
            for bad in ("0f3a44ca00", "f20f3a44ca00", "f30f3a44ca00",
                        "660f3a40ca00", "660f3a42ca00"):
                with self.assertRaises(mod.EvidenceError):
                    run(mod, bad, xmm={1: DEST, 2: SRC})


if __name__ == "__main__":
    unittest.main()
