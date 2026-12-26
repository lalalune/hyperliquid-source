#!/usr/bin/env python3
"""MOVNTPS/MOVNTPD (0F 2B / 66 0F 2B) in node #115 evaluators.

Intel SDM: MOVNTPS/MOVNTPD store the source xmm register to m128 using a
non-temporal hint; the destination must be memory (mod=11 is #UD) and
16-byte aligned (unaligned is #GP). Both
tools decoded the sibling MOVAPS store (0F 29) but refused 0f 2b 00 and
66 0f 2b 00 as undecodable. The F2/F3 forms stay refused.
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


TOOLS = (load("twap_slice_115"), load("staking_admission_gate115"))
VAL = 0xB3B3B3B3B2B2B2B2B1B1B1B1B0B0B0B0


class FakeImage:
    def __init__(self, code):
        self.blob = code

    def offset(self, va):
        return va - 0x1000


def run(mod, hexcode, xmm=None):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    mach = mod.Machine(FakeImage(code))
    for index, value in (xmm or {}).items():
        mach.xmm[index] = value
    mach.regs[0] = mod.HEAP_BASE
    row = mod.decode(mach.read_code, 0x1000)
    return mach, row, mach.step(row)


class Movnt(unittest.TestCase):
    def test_movntps_and_movntpd_store(self):
        for mod in TOOLS:
            mach, row, nxt = run(mod, "0f2b00", xmm={0: VAL})
            self.assertEqual((row.op, nxt), ("movntps", 0x1003))
            self.assertEqual(mach.memory.read(mod.HEAP_BASE, 16), VAL)
            self.assertEqual(mach.xmm[0], VAL)
            mach, row, nxt = run(mod, "660f2b00", xmm={0: VAL})
            self.assertEqual((row.op, nxt), ("movntpd", 0x1004))
            self.assertEqual(mach.memory.read(mod.HEAP_BASE, 16), VAL)

    def test_extended_source_and_sibling(self):
        for mod in TOOLS:
            mach, row, nxt = run(mod, "440f2b00", xmm={8: VAL})
            self.assertEqual((row.op, nxt), ("movntps", 0x1004))
            self.assertEqual(mach.memory.read(mod.HEAP_BASE, 16), VAL)
            mach, row, _ = run(mod, "0f2900", xmm={0: VAL})
            self.assertEqual(mach.memory.read(mod.HEAP_BASE, 16), VAL)

    def test_unaligned_destination_refused(self):
        for mod in TOOLS:
            for code in ("0f2b00", "660f2b00"):
                mach = mod.Machine(FakeImage(bytes.fromhex(code) + b"\x90" * 16))
                mach.xmm[0] = VAL
                mach.regs[0] = mod.HEAP_BASE + 8
                with self.assertRaises(mod.Halt):
                    mach.step(mod.decode(mach.read_code, 0x1000))

    def test_register_operand_and_prefixes_refused(self):
        for mod in TOOLS:
            for bad in ("0f2bc0", "660f2bc0", "f20f2b00", "f30f2b00"):
                with self.assertRaises(mod.EvidenceError):
                    run(mod, bad, xmm={0: VAL})


if __name__ == "__main__":
    unittest.main()
