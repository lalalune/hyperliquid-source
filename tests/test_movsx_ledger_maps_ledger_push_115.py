#!/usr/bin/env python3
"""MOVSX (0F BE/BF) in the ledger interpreters (#115).

Both ledger tools decoded MOVZX (0F B6/B7) but refused its signed
twin MOVSX outright ("unlisted opcode 0f be/bf"), although
0F BE /r is MOVSX r32, r/m8 and 0F BF /r is MOVSX r32, r/m16:
the source is sign-extended to the destination width (16-bit with
66, preserving the upper bits; 64-bit with REX.W; otherwise 32-bit
with the upper half zeroed) and no flags are affected.
"""
import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("ledger_maps_115"), load("ledger_push_115")]
VA = 0x1000
PRESET = 0x1122334455667788


def run(module, hexbytes, rcx=0):
    code = bytes.fromhex(hexbytes) + b"\xc3"
    insns = [module.decode_one(code, 0, VA),
             module.decode_one(code, len(code) - 1, VA + len(code) - 1)]
    machine = object.__new__(module.Machine)
    machine.code = {ins.va: ins for ins in insns}
    machine.regs = [PRESET] * 16
    machine.regs[1] = rcx
    machine.regs[4] = 0x8000
    machine.xmm = [[0, 0] for _ in range(16)]
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = True
    machine.seen = set()
    machine.run(VA)
    return insns[0], machine


class MovsxLedger(unittest.TestCase):
    def test_byte_source_sign_extends_to_r32_zeroing_upper(self):
        for module in MODULES:
            ins, machine = run(module, "0fbec1", rcx=0xdeadbeef00000080)
            self.assertEqual((ins.op, ins.width, ins.size), ("movsx", 32, 3))
            self.assertEqual(machine.regs[0], 0xffffff80)
            self.assertTrue(machine.cf and machine.zf and machine.sf
                            and machine.of and machine.pf)

    def test_word_source_sign_extends_to_r64_with_rex_w(self):
        for module in MODULES:
            ins, machine = run(module, "480fbfc1", rcx=0x123456789abc8001)
            self.assertEqual((ins.op, ins.width, ins.size), ("movsx", 64, 4))
            self.assertEqual(machine.regs[0], 0xffffffffffff8001)

    def test_66_destination_is_r16_preserving_upper_bits(self):
        for module in MODULES:
            ins, machine = run(module, "660fbec1", rcx=0x7f)
            self.assertEqual((ins.op, ins.width, ins.size), ("movsx", 16, 4))
            self.assertEqual(machine.regs[0], 0x112233445566007f)

    def test_positive_word_and_movzx_control(self):
        for module in MODULES:
            ins, machine = run(module, "0fbfc1", rcx=0xffff7fff)
            self.assertEqual(machine.regs[0], 0x00007fff)
            ins, machine = run(module, "0fb6c1", rcx=0x80)
            self.assertEqual((ins.op, machine.regs[0]), ("movzx", 0x80))


if __name__ == "__main__":
    unittest.main()
