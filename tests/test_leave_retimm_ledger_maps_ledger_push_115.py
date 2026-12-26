#!/usr/bin/env python3
"""LEAVE (0xC9) and RET imm16 (0xC2) in the ledger interpreters (#115).

Both ledger tools decoded plain RET (0xC3) and POP r64, but refused
the other two epilogue forms outright ("unlisted opcode c9/c2"):
LEAVE is RSP := RBP then pop RBP (66 C9 moves only SP/BP, upper bits
preserved), and RET imm16 pops the return address then releases
imm16 more stack bytes. Flags are untouched by both.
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
SAVED_RBP = 0x1122334455667788


def run(module, hexbytes, rsp_off=0x40, rbp=None):
    code = bytes.fromhex(hexbytes)
    insns, i = [], 0
    while i < len(code):
        ins = module.decode_one(code, i, VA + i)
        insns.append(ins)
        i += ins.size
    machine = module.Machine(None, insns)
    arena = machine.arena(0x1000, strict=False)
    machine.store(arena.base, 8, SAVED_RBP)
    machine.regs[4] = arena.base + rsp_off
    machine.regs[5] = arena.base if rbp is None else rbp(arena.base)
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = True
    machine.run(VA)
    return insns, machine, arena.base


class LeaveRetImmLedger(unittest.TestCase):
    def test_leave_then_ret_imm16(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                insns, m, base = run(module, "c9c20800")
                self.assertEqual([(i.op, i.width, i.size) for i in insns],
                                 [("leave", 64, 1), ("ret", 64, 3)])
                self.assertEqual(m.regs[5], SAVED_RBP)
                # leave: rsp = base+8; ret $8: rsp += 8 + 8.
                self.assertEqual(m.regs[4], base + 24)
                self.assertTrue(m.cf and m.zf and m.sf and m.of and m.pf)

    def test_leave16_preserves_upper_bits(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                insns, m, base = run(
                    module, "66c9c3",
                    rbp=lambda b: 0xbbbb000000000000 | (b & 0xffff))
                self.assertEqual((insns[0].op, insns[0].width), ("leave", 16))
                self.assertEqual(m.regs[5],
                                 0xbbbb000000000000 | (SAVED_RBP & 0xffff))
                # SP := BP (= base low bits), pop BP, SP += 2; then the
                # plain RET pops 8 more.
                self.assertEqual(m.regs[4], base + 2 + 8)

    def test_ret_imm16_16bit_and_plain_ret_control(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                insns, m, base = run(module, "66c20400", rsp_off=0)
                self.assertEqual((insns[0].op, insns[0].width, insns[0].size),
                                 ("ret", 16, 4))
                self.assertEqual(m.regs[4], base + 2 + 4)
                insns, m, base = run(module, "c3", rsp_off=0)
                self.assertEqual(m.regs[4], base + 8)


if __name__ == "__main__":
    unittest.main()
