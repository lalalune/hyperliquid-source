#!/usr/bin/env python3
"""Signed conditions cc12-15 (JL/JGE/JLE/JG) in the node #115 EVM create/log evaluators.

Both decoders accept the full SETcc/Jcc/CMOVcc ranges (0F 90-9F, 0F 80-8F,
0F 40-4F) and step() routes op & 15 into Machine.cond, but cond only
implemented cc0-11, so a decoded SETL/JL/CMOVL raised "unsupported
condition 12".  Signed less is SF != OF; JLE adds ZF, JG is its negation.
OF poisoned to None (undefined, e.g. after a multi-bit shift) must still
refuse, exactly like cc0/1.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for _name in ("elf_index", "fde_extents"):
    sys.modules.setdefault(_name, types.ModuleType(_name))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("evm_create_opcodes_115"), load("evm_log_opcodes_115")]


def machine(module, sf, of, zf):
    mach = module.Machine.__new__(module.Machine)
    mach.sf, mach.of, mach.zf = sf, of, zf
    mach.cf = mach.pf = False
    return mach


class SignedConditions(unittest.TestCase):
    def test_truth_table(self):
        # (sf, of, zf) -> (JL, JGE, JLE, JG)
        cases = {
            (False, False, False): (False, True, False, True),
            (False, False, True): (False, True, True, False),
            (True, False, False): (True, False, True, False),
            (False, True, False): (True, False, True, False),
            (True, True, False): (False, True, False, True),
            (True, True, True): (False, True, True, False),
        }
        for module in MODULES:
            for (sf, of, zf), want in cases.items():
                mach = machine(module, sf, of, zf)
                got = tuple(mach.cond(cc, 0x1000) for cc in (12, 13, 14, 15))
                self.assertEqual(got, want, (module.__name__, sf, of, zf))

    def test_decoded_setl_reaches_cond(self):
        for module in MODULES:
            form = module.decode(bytes.fromhex("0f9cc0"), 0x1000)  # setl al
            self.assertEqual(form["op"] & 15, 12)

    def test_undefined_of_refuses(self):
        for module in MODULES:
            mach = machine(module, True, None, False)
            for cc in (12, 13, 14, 15):
                with self.assertRaises(module.ToolError):
                    mach.cond(cc, 0x1000)


if __name__ == "__main__":
    unittest.main()
