#!/usr/bin/env python3
"""PUSHF/POPF (9C/9D) in the node #115 twap-slice / vault-withdraw-gate evaluators.

Intel SDM: 9C is PUSHF and 9D is POPF; in 64-bit mode the stack
operand is 64-bit by default and 16-bit with a 66 prefix (there is
no 32-bit form).  PUSHF stores CF/PF/ZF/SF/OF (plus the reserved
bit 1 and IF in the ordinary CPL3 image); POPF loads the status
flags back.

Neither evaluator decoded 9C/9D at all, so every PUSHF/POPF fell
through to "undecodable opcode 0x9c/0x9d", although sibling #115
evaluators (twap-advance, transport-lz4-compress) model both.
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


MODULES = (load("twap_slice_115"), load("vault_withdraw_gate_115"))
TOP = 0x7FF000000  # STACK_TOP in both tools


def run(module, hexcode, flags=(), stack_value=None):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    row = module.decode(lambda va, n: code[:n], 0x1000)
    mach = module.Machine(None)
    mach.regs[module.RSP] = TOP - 0x100
    for name in flags:
        setattr(mach, name, True)
    if stack_value is not None:
        mach.memory.write(TOP - 0x100, 8, stack_value)
    mach.step(row)
    return mach


class PushfPopf(unittest.TestCase):
    def test_pushfq_stores_modelled_flags(self):
        for module in MODULES:
            mach = run(module, "9c", flags=("cf", "zf", "of"))
            self.assertEqual(mach.regs[module.RSP], TOP - 0x108)
            # CF | reserved 1 | ZF | IF | OF; PF/SF clear.
            self.assertEqual(mach.memory.read(TOP - 0x108, 8),
                             0x001 | 0x002 | 0x040 | 0x200 | 0x800)

    def test_pushfw_stores_two_bytes(self):
        for module in MODULES:
            mach = run(module, "669c", flags=("pf", "sf"))
            self.assertEqual(mach.regs[module.RSP], TOP - 0x102)
            self.assertEqual(mach.memory.read(TOP - 0x102, 2),
                             0x002 | 0x004 | 0x080 | 0x200)

    def test_popfq_loads_modelled_flags(self):
        for module in MODULES:
            mach = run(module, "9d", stack_value=0x001 | 0x004 | 0x080 | 0x800)
            self.assertEqual(mach.regs[module.RSP], TOP - 0xF8)
            self.assertTrue(mach.cf and mach.pf and mach.sf and mach.of)
            self.assertFalse(mach.zf)

    def test_popfw_loads_two_bytes(self):
        for module in MODULES:
            mach = run(module, "669d", flags=("cf", "of"),
                       stack_value=0x040)
            self.assertEqual(mach.regs[module.RSP], TOP - 0xFE)
            self.assertTrue(mach.zf)
            self.assertFalse(mach.cf or mach.of)

    def test_pushf_popf_round_trip(self):
        for module in MODULES:
            mach = run(module, "9c", flags=("cf", "sf"))
            code = bytes.fromhex("9d") + b"\x90" * 16
            mach.cf = mach.sf = False
            mach.zf = True
            mach.step(module.decode(lambda va, n: code[:n], 0x1000))
            self.assertTrue(mach.cf and mach.sf)
            self.assertFalse(mach.zf)
            self.assertEqual(mach.regs[module.RSP], TOP - 0x100)

    def test_popf_trap_flag_refused(self):
        for module in MODULES:
            with self.assertRaises(module.Halt):
                run(module, "9d", stack_value=0x100)

    def test_popf_direction_flag_refused(self):
        # DF (bit 10) is not modelled and no string form is decoded,
        # so POPF must refuse it rather than drop it silently.
        for module in MODULES:
            with self.assertRaises(module.Halt):
                run(module, "9d", stack_value=0x400)
            with self.assertRaises(module.Halt):
                run(module, "669d", stack_value=0x400)


if __name__ == "__main__":
    unittest.main()
