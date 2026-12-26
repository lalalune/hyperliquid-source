#!/usr/bin/env python3
"""PSIGNB/W/D (66 0F 38 08/09/0A) in the node #115 TWAP evaluators.

Intel SDM: PSIGNB, PSIGNW and PSIGND negate, zero, or keep each
destination lane according to the sign of the matching source lane:
a negative source lane negates the destination lane (wrapping, so
the most-negative value stays itself), a zero source lane zeroes it,
and a positive source lane leaves it unchanged.  The 66 prefix is
mandatory.  Both tools used to raise "undecodable opcode 0xf" for
every PSIGN form because the 0F escape chain had no 0F 38 arm.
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


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("twap_advance_115"), load("twap_finish_115")]


class FakeMemory:
    def __init__(self, blob=b"", base=0x2000):
        self.blob, self.base = blob, base

    def bytes_at(self, addr, count):
        return self.blob[addr - self.base:addr - self.base + count]


def run(module, hexcode, xmm=None, regs=None, memory=None):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    row = module.decode(lambda va, n: code[:n], 0x1000)
    mach = module.Machine.__new__(module.Machine)
    mach.regs = [0] * 16
    for reg, value in (regs or {}).items():
        mach.regs[reg] = value
    mach.xmm = [0] * 16
    for reg, value in (xmm or {}).items():
        mach.xmm[reg] = value
    mach.memory = memory or FakeMemory()
    mach.step(row)
    return mach


def pack(lanes, size):
    return sum((lane & ((1 << (8 * size)) - 1)) << (8 * size * i)
               for i, lane in enumerate(lanes))


class Psign(unittest.TestCase):
    def test_psignb(self):
        for module in MODULES:
            # 66 0f 38 08 c1: psignb xmm0, xmm1
            dest = [5, -5, 0x80, 0x7F] + [1] * 12
            src = [-1, 1, -128, 0] + [1] * 12
            mach = run(module, "660f3808c1",
                       {0: pack(dest, 1), 1: pack(src, 1)})
            self.assertEqual(mach.xmm[0],
                             pack([-5, -5, 0x80, 0] + [1] * 12, 1),
                             module.__name__)

    def test_psignw(self):
        for module in MODULES:
            # 66 0f 38 09 c1: psignw xmm0, xmm1
            dest = [1000, -1000, -32768, 32767, 0, -1, 2, -2]
            src = [-1, -1, -1, 0, -1, 1, 0, 1]
            mach = run(module, "660f3809c1",
                       {0: pack(dest, 2), 1: pack(src, 2)})
            self.assertEqual(
                mach.xmm[0],
                pack([-1000, 1000, -32768, 0, 0, -1, 0, -2], 2),
                module.__name__)

    def test_psignd_memory_and_rex_destination(self):
        for module in MODULES:
            # 66 44 0f 38 0a 03: psignd xmm8, [rbx]
            src = pack([-1, 0, 1, -2147483648], 4)
            mach = run(module, "66440f380a03",
                       {8: pack([7, 7, 7, -2147483648], 4)},
                       regs={module.RBX: 0x2000},
                       memory=FakeMemory(src.to_bytes(16, "little")))
            self.assertEqual(
                mach.xmm[8],
                pack([-7, 0, 7, -2147483648], 4),
                module.__name__)

    def test_66_prefix_is_mandatory(self):
        for module in MODULES:
            for hexcode in ("0f3808c1", "f3660f3809c1", "f2660f380ac1"):
                code = bytes.fromhex(hexcode) + b"\x90" * 16
                with self.assertRaises(module.EvidenceError,
                                       msg=(module.__name__, hexcode)):
                    module.decode(lambda va, n: code[:n], 0x1000)


if __name__ == "__main__":
    unittest.main()
