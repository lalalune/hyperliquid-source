#!/usr/bin/env python3
"""Undefined SF/ZF after MUL/IMUL and CF/OF/SF/ZF after DIV, node #115
transport HPACK evaluators.

Intel SDM: MUL/IMUL define only CF/OF (SF/ZF/AF/PF undefined); DIV
leaves CF/OF/SF/ZF/AF/PF all undefined.  Both tools already poison PF
to None in step() and condition() refuses JP/JNP on it, but SF/ZF (and
CF/OF after DIV) kept their stale pre-instruction values, so a decoded
SETS/SETE/JB/JO after mul/div silently read flags the instruction does
not define.  Poison them the same way and refuse in condition(); the
defined CF/OF after mul/imul must still evaluate.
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


MODULES = [load("transport_hpack_decode_115"), load("transport_hpack_encode_115")]


def run(module, hexcode, regs):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    row = module.decode(lambda va, n: code[:n], 0x1000)
    mach = module.Machine.__new__(module.Machine)
    mach.regs = [0] * 16
    for reg, value in regs.items():
        mach.regs[reg] = value
    mach.cf = mach.of = mach.sf = mach.zf = mach.pf = True  # stale preset
    mach.step(row)
    return mach


class MulDivUndefinedFlags(unittest.TestCase):
    def test_imul2_sf_zf_undefined_cf_of_defined(self):
        for module in MODULES:
            # imul eax, ecx with eax=2, ecx=3 -> eax=6, CF=OF=0 defined
            mach = run(module, "0fafc1", {module.RAX: 2, module.RCX: 3})
            self.assertEqual(mach.regs[module.RAX], 6, module.__name__)
            self.assertFalse(mach.condition(2), module.__name__)   # JB: CF=0
            self.assertFalse(mach.condition(0), module.__name__)   # JO: OF=0
            for cc in (4, 5, 8, 9, 10, 11, 12, 14):  # ZF/SF/PF readers
                with self.assertRaises(module.Halt, msg=(module.__name__, cc)):
                    mach.condition(cc)

    def test_mul_sf_zf_undefined(self):
        for module in MODULES:
            # mul ecx with eax=2, ecx=3 -> edx:eax=6, CF=OF=0 defined
            mach = run(module, "f7e1", {module.RAX: 2, module.RCX: 3})
            self.assertEqual(mach.regs[module.RAX], 6, module.__name__)
            self.assertFalse(mach.condition(2), module.__name__)
            for cc in (4, 8):
                with self.assertRaises(module.Halt, msg=(module.__name__, cc)):
                    mach.condition(cc)

    def test_div_all_status_flags_undefined(self):
        for module in MODULES:
            # div ecx with edx:eax=10, ecx=2 -> eax=5, edx=0
            mach = run(module, "f7f1", {module.RAX: 10, module.RCX: 2, module.RDX: 0})
            self.assertEqual(mach.regs[module.RAX], 5, module.__name__)
            for cc in (0, 2, 4, 6, 8, 10, 12, 14):
                with self.assertRaises(module.Halt, msg=(module.__name__, cc)):
                    mach.condition(cc)


if __name__ == "__main__":
    unittest.main()
