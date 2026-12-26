#!/usr/bin/env python3
"""POPCNT (F3 0F B8) in node #115 evaluators.

Intel SDM: POPCNT counts the set bits in the r/m16/32/64 source
into the destination register; ZF is set iff the source is zero
and CF/OF/SF/AF/PF clear. Both tools decoded the sibling bit-scan
forms BSF (0F BC) and TZCNT (F3 0F BC) but refused f3 0f b8 c1
(popcnt %ecx,%eax) as undecodable. The bare (JMPE) and F2 forms
stay refused.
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


TOOLS = (load("twap_slice_115"), load("vault_withdraw_gate_115"))


class FakeImage:
    def __init__(self, code):
        self.blob = code

    def offset(self, va):
        return va - 0x1000


def run(mod, hexcode, regs=None):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    mach = mod.Machine(FakeImage(code))
    for index, value in (regs or {}).items():
        mach.regs[index] = value
    row = mod.decode(mach.read_code, 0x1000)
    return mach, mach.step(row)


class Popcnt(unittest.TestCase):
    def test_counts_and_zero_flag(self):
        for mod in TOOLS:
            mach, nxt = run(mod, "f30fb8c1", regs={0: 0xDEADBEEF, 1: 0b101101})
            self.assertEqual(nxt, 0x1004)
            self.assertEqual(mach.regs[0], 4)
            self.assertFalse(mach.zf)
            mach, _ = run(mod, "f30fb8c1", regs={0: 7, 1: 0})
            self.assertEqual(mach.regs[0], 0)
            self.assertTrue(mach.zf)
            mach, _ = run(mod, "f30fb8c1", regs={1: 0xFFFFFFFF})
            self.assertEqual(mach.regs[0], 32)

    def test_widths_memory_and_extended_registers(self):
        for mod in TOOLS:
            # 64-bit source counts bits above bit 31; 16-bit keeps the
            # destination's upper bits and ignores source bits above 15.
            mach, nxt = run(mod, "f3480fb8c1", regs={1: 0x80000000000000FF})
            self.assertEqual(nxt, 0x1005)
            self.assertEqual(mach.regs[0], 9)
            mach, _ = run(mod, "66f30fb8c1",
                          regs={0: 0x1234567800000000, 1: 0xFFFF0000})
            self.assertEqual(mach.regs[0], 0x1234567800000000)
            mach, _ = run(mod, "66f30fb8c1",
                          regs={0: 0x1234567800000000, 1: 0x0000FFFF})
            self.assertEqual(mach.regs[0], 0x1234567800000010)
            # Memory source and REX.R/REX.B extended registers.
            code = bytes.fromhex("f30fb808") + b"\x90" * 16
            mach = mod.Machine(FakeImage(code))
            mach.memory.write(mod.HEAP_BASE, 4, 0b111100001111)
            mach.regs[0] = mod.HEAP_BASE
            mach.step(mod.decode(mach.read_code, 0x1000))
            self.assertEqual(mach.regs[1], 8)
            mach, _ = run(mod, "f3440fb8c1", regs={1: 0b111})
            self.assertEqual(mach.regs[8], 3)
            mach, _ = run(mod, "f3410fb8c1", regs={9: 0b1111})
            self.assertEqual(mach.regs[0], 4)

    def test_flags_sibling_and_refused_forms(self):
        for mod in TOOLS:
            code = bytes.fromhex("f30fb8c1") + b"\x90" * 16
            mach = mod.Machine(FakeImage(code))
            mach.regs[1] = 1
            mach.cf = mach.of = mach.sf = mach.pf = True
            mach.step(mod.decode(mach.read_code, 0x1000))
            self.assertFalse(mach.cf or mach.of or mach.sf or mach.pf)
            self.assertFalse(mach.zf)
            mach, _ = run(mod, "0fbcc1", regs={1: 0b101000})  # bsf sibling
            self.assertEqual(mach.regs[0], 3)
            mach, _ = run(mod, "f30fbcc1", regs={1: 0b101000})  # tzcnt
            self.assertEqual(mach.regs[0], 3)
            for bad in ("0fb8c1", "f20fb8c1", "f2f30fb8c1"):
                with self.assertRaises(mod.EvidenceError):
                    run(mod, bad, regs={1: 1})


if __name__ == "__main__":
    unittest.main()
