#!/usr/bin/env python3
"""PSHUFB (66 0F 38 00) in the node #115 TWAP evaluators.

Intel SDM: PSHUFB xmm1, xmm2/m128 shuffles the bytes of xmm1 under
the control bytes of the source: result byte i is zero when control
byte i has its high bit set, otherwise the destination byte selected
by the low nibble of control byte i.  The 66 prefix is mandatory.
Both tools used to raise "undecodable opcode 0xf" for every PSHUFB
form because the 0F escape chain has no 0F 38 arm at all.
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
DATA = int.from_bytes(bytes(range(16)), "little")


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


class Pshufb(unittest.TestCase):
    def test_reverse_bytes(self):
        for module in MODULES:
            control = int.from_bytes(bytes(range(15, -1, -1)), "little")
            # 66 0f 38 00 c1: pshufb xmm0, xmm1
            mach = run(module, "660f3800c1", {0: DATA, 1: control})
            self.assertEqual(mach.xmm[0],
                             int.from_bytes(bytes(range(15, -1, -1)), "little"),
                             module.__name__)
            self.assertEqual(mach.xmm[1], control, module.__name__)

    def test_high_bit_zeroes_and_low_nibble_selects(self):
        for module in MODULES:
            # Control bytes: 0x80, 0xff, 0x1f, 0x0f, then identity.
            control = bytes([0x80, 0xFF, 0x1F, 0x0F] + list(range(4, 16)))
            mach = run(module, "660f3800c1",
                       {0: DATA, 1: int.from_bytes(control, "little")})
            self.assertEqual(mach.xmm[0].to_bytes(16, "little"),
                             bytes([0, 0, 15, 15] + list(range(4, 16))),
                             module.__name__)

    def test_memory_control_and_rex_destination(self):
        for module in MODULES:
            # 66 44 0f 38 00 03: pshufb xmm8, [rbx]
            control = bytes([3, 2, 1, 0] + [0x80] * 12)
            mach = run(module, "66440f380003", {8: DATA},
                       regs={module.RBX: 0x2000},
                       memory=FakeMemory(control))
            self.assertEqual(mach.xmm[8].to_bytes(16, "little"),
                             bytes([3, 2, 1, 0] + [0] * 12), module.__name__)

    def test_66_prefix_is_mandatory(self):
        for module in MODULES:
            for hexcode in ("0f3800c1", "f3660f3800c1", "f2660f3800c1"):
                code = bytes.fromhex(hexcode) + b"\x90" * 16
                with self.assertRaises(module.EvidenceError,
                                       msg=(module.__name__, hexcode)):
                    module.decode(lambda va, n: code[:n], 0x1000)


if __name__ == "__main__":
    unittest.main()
