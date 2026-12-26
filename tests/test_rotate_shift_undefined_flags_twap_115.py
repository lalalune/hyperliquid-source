#!/usr/bin/env python3
"""Undefined flags after rotates/shifts, node #115 TWAP evaluators.

Intel SDM: ROL/ROR/RCL/RCR define only CF, plus OF for a masked count
of 1; SF/ZF/AF/PF are undefined.  SHL/SHR/SAR define CF/SF/ZF/PF for a
nonzero masked count, but OF only for a count of 1.  A masked count of
0 leaves every flag unchanged.  Both tools used to keep the stale
pre-instruction SF/ZF/PF after a rotate (and stale/cleared OF after a
multi-bit shift), so a following SETcc/CMOVcc/Jcc read flags the
instruction does not define.  Poison them to None and refuse in
condition()/pushf, mirroring the existing PF poison after mul/div.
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


def run(module, hexcode, eax):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    row = module.decode(lambda va, n: code[:n], 0x1000)
    mach = module.Machine.__new__(module.Machine)
    mach.regs = [0] * 16
    mach.regs[module.RAX] = eax
    mach.cf = mach.of = mach.sf = mach.zf = mach.pf = True  # stale preset
    mach.step(row)
    return mach


class RotateShiftUndefinedFlags(unittest.TestCase):
    def test_rol_multi_sf_zf_pf_of_undefined_cf_defined(self):
        for module in MODULES:
            mach = run(module, "c1c002", 0x40000000)  # rol eax, 2 -> 1
            self.assertEqual(mach.regs[module.RAX], 1, module.__name__)
            self.assertTrue(mach.condition(2), module.__name__)  # JB: CF=1
            for cc in (0, 4, 6, 8, 10, 12, 14):  # OF/ZF/SF/PF readers
                with self.assertRaises(module.Halt, msg=(module.__name__, cc)):
                    mach.condition(cc)

    def test_ror_one_of_defined_sf_zf_pf_undefined(self):
        for module in MODULES:
            mach = run(module, "d1c8", 1)  # ror eax, 1 -> 0x80000000
            self.assertEqual(mach.regs[module.RAX], 0x80000000, module.__name__)
            self.assertTrue(mach.condition(2), module.__name__)  # CF=1
            self.assertTrue(mach.condition(0), module.__name__)  # OF=1
            for cc in (4, 8, 10):
                with self.assertRaises(module.Halt, msg=(module.__name__, cc)):
                    mach.condition(cc)

    def test_rcl_multi_undefined(self):
        for module in MODULES:
            mach = run(module, "c1d003", 0x20000000)  # rcl eax, 3, CF in=1
            self.assertTrue(mach.condition(2) in (True, False), module.__name__)
            for cc in (0, 4, 8, 10):
                with self.assertRaises(module.Halt, msg=(module.__name__, cc)):
                    mach.condition(cc)

    def test_shl_multi_of_undefined_others_defined(self):
        for module in MODULES:
            mach = run(module, "c1e002", 0x40000000)  # shl eax, 2 -> 0
            self.assertEqual(mach.regs[module.RAX], 0, module.__name__)
            self.assertTrue(mach.condition(2), module.__name__)   # CF=1
            self.assertTrue(mach.condition(4), module.__name__)   # ZF=1
            self.assertFalse(mach.condition(8), module.__name__)  # SF=0
            self.assertTrue(mach.condition(10), module.__name__)  # PF=1
            for cc in (0, 12, 14):  # OF readers
                with self.assertRaises(module.Halt, msg=(module.__name__, cc)):
                    mach.condition(cc)

    def test_shr_one_of_defined(self):
        for module in MODULES:
            mach = run(module, "d1e8", 3)  # shr eax, 1 -> 1
            self.assertEqual(mach.regs[module.RAX], 1, module.__name__)
            self.assertTrue(mach.condition(2), module.__name__)   # CF=1
            self.assertFalse(mach.condition(0), module.__name__)  # OF=0
            self.assertFalse(mach.condition(4), module.__name__)  # ZF=0

    def test_count_zero_flags_unchanged(self):
        for module in MODULES:
            for hexcode in ("c1c000", "c1e000"):  # rol/shl eax, 0
                mach = run(module, hexcode, 0x12345678)
                self.assertEqual(mach.regs[module.RAX], 0x12345678, module.__name__)
                for cc in (0, 2, 4, 8, 10):
                    self.assertTrue(mach.condition(cc), (module.__name__, hexcode, cc))

    def test_pushf_after_rotate_refused(self):
        for module in MODULES:
            mach = run(module, "c1c002", 0x40000000)
            code = b"\x9c" + b"\x90" * 16  # pushf
            row = module.decode(lambda va, n: code[:n], 0x1000)
            with self.assertRaises(module.Halt, msg=module.__name__):
                mach.step(row)


if __name__ == "__main__":
    unittest.main()
