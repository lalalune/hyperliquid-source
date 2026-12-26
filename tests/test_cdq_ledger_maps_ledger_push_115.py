#!/usr/bin/env python3
"""CWD/CDQ/CQO (0x99) in the ledger interpreters (#115).

Both ledger tools decoded CBW/CWDE/CDQE (0x98) but refused its
twin 0x99 outright ("unlisted opcode 99"), although 66 99 is CWD
(DX = sign of AX, upper RDX preserved), 99 is CDQ (EDX = sign of
EAX, upper RDX zeroed) and REX.W 99 is CQO (RDX = sign of RAX).
RAX itself and all flags are untouched.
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


def run(module, hexbytes, rax=0):
    code = bytes.fromhex(hexbytes) + b"\xc3"
    insns = [module.decode_one(code, 0, VA),
             module.decode_one(code, len(code) - 1, VA + len(code) - 1)]
    machine = object.__new__(module.Machine)
    machine.code = {ins.va: ins for ins in insns}
    machine.regs = [PRESET] * 16
    machine.regs[0] = rax
    machine.regs[4] = 0x8000
    machine.xmm = [[0, 0] for _ in range(16)]
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = True
    machine.seen = set()
    machine.run(VA)
    return insns[0], machine


class CdqLedger(unittest.TestCase):
    def test_cdq_negative_eax_fills_edx_zeroing_upper(self):
        for module in MODULES:
            ins, m = run(module, "99", rax=0x11223344ffffffff)
            self.assertEqual((ins.op, ins.width, ins.size), ("cdq", 32, 1))
            self.assertEqual(m.regs[2], 0xffffffff)
            self.assertEqual(m.regs[0], 0x11223344ffffffff)
            self.assertTrue(m.cf and m.zf and m.sf and m.of and m.pf)

    def test_cdq_positive_eax_clears_edx(self):
        for module in MODULES:
            ins, m = run(module, "99", rax=0xdeadbeef7fffffff)
            self.assertEqual(m.regs[2], 0)

    def test_cwd_66_fills_dx_preserving_upper_rdx(self):
        for module in MODULES:
            ins, m = run(module, "6699", rax=0x1122334455668001)
            self.assertEqual((ins.op, ins.width, ins.size), ("cwd", 16, 2))
            self.assertEqual(m.regs[2], 0x112233445566ffff)
            ins, m = run(module, "6699", rax=0x80007fff)
            self.assertEqual(m.regs[2], 0x1122334455660000)

    def test_cqo_rex_w_fills_rdx_and_cbw_control(self):
        for module in MODULES:
            ins, m = run(module, "4899", rax=0x8000000000000001)
            self.assertEqual((ins.op, ins.width, ins.size), ("cqo", 64, 2))
            self.assertEqual(m.regs[2], 0xffffffffffffffff)
            ins, m = run(module, "4899", rax=0x7fffffffffffffff)
            self.assertEqual(m.regs[2], 0)
            ins, m = run(module, "98", rax=0x80)
            self.assertEqual((ins.op, m.regs[0]), ("cwde", 0x80))


if __name__ == "__main__":
    unittest.main()
