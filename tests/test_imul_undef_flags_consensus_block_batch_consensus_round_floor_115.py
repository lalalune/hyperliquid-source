#!/usr/bin/env python3
"""MUL/IMUL undefined SF/ZF/AF/PF in consensus-block-batch / consensus-round-floor (#115).

Pinned bodies use these instructions (consensus_round_floor_115 floor
scan 0x294acb0: 48 0f af c8 imul rcx,rax at 0x294acf0, plus
4c 69 fd b0 01 00 00 imul r15,rbp,0x1b0 at 0x294ad57;
consensus_block_batch_115 known-hash ring search 0x24c5ba0:
48 69 cd 98 01 00 00 imul rcx,rbp,0x198 at 0x24c5c30, plus
48 6b cd 38 imul rcx,rbp,0x38 at 0x24c5e10). MUL and IMUL (all
forms) define only CF and OF; SF, ZF, AF and PF are undefined
(Intel SDM). Both interpreters left SF/ZF/AF/PF holding whatever
the previous instruction produced, so a later je/js/jl/setcc/cmov
silently consumed a stale flag value.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import consensus_block_batch_115 as bole  # noqa: E402
import consensus_round_floor_115 as ring  # noqa: E402

MODULES = (bole, ring)
IMUL_RSI_RCX_70 = bytes.fromhex("486bf170")  # imul rsi, rcx, 0x70
MUL_RBX = bytes.fromhex("48f7e3")            # mul rbx


def run(mod, code, setup):
    machine = mod.Machine(None)
    setup(machine)
    machine.sf = machine.zf = machine.af = machine.pf = True
    machine.cf = machine.of = True
    row = mod.decode(lambda va, n: code.ljust(16, b"\x90")[:n], 0x1000)
    machine.step(row)
    return machine


def run_imul(mod, source):
    return run(mod, IMUL_RSI_RCX_70,
               lambda m: m.regs.__setitem__(mod.RCX, source))


def run_mul(mod, left, right):
    def setup(m):
        m.regs[mod.RAX] = left
        m.regs[mod.RBX] = right
    return run(mod, MUL_RBX, setup)


class MulImulUndefFlags(unittest.TestCase):
    def test_imul_undefined_flags_poisoned_both(self):
        for mod in MODULES:
            m = run_imul(mod, 3)
            self.assertEqual(m.regs[mod.RSI], 0x150, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.of, False, mod.__name__)
            for flag in ("sf", "zf", "af", "pf"):
                self.assertIsNone(getattr(m, flag), (mod.__name__, flag))

    def test_mul_undefined_flags_poisoned_both(self):
        for mod in MODULES:
            m = run_mul(mod, 3, 5)
            self.assertEqual(m.regs[mod.RAX], 15, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.of, False, mod.__name__)
            for flag in ("sf", "zf", "af", "pf"):
                self.assertIsNone(getattr(m, flag), (mod.__name__, flag))

    def test_condition_on_undefined_flag_halts_both(self):
        for mod in MODULES:
            m = run_imul(mod, 3)
            for code in (4, 5, 6, 8, 10, 12, 14):  # je jne jbe js jp jl jle
                with self.assertRaises(mod.Halt,
                                       msg="%s cc=%d" % (mod.__name__, code)):
                    m.condition(code)

    def test_setcc_on_undefined_flag_halts_both(self):
        for mod in MODULES:
            m = run_mul(mod, 3, 5)
            row = mod.decode(
                lambda va, n: bytes.fromhex("0f94c0").ljust(16, b"\x90")[:n],
                0x1000)  # sete al
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                m.step(row)

    def test_defined_cf_of_conditions_still_work_both(self):
        for mod in MODULES:
            m = run_imul(mod, 1 << 62)
            self.assertIs(m.cf, True, mod.__name__)
            self.assertIs(m.of, True, mod.__name__)
            self.assertTrue(m.condition(2), mod.__name__)   # jb
            self.assertTrue(m.condition(0), mod.__name__)   # jo
            m = run_mul(mod, 1 << 63, 2)
            self.assertIs(m.cf, True, mod.__name__)
            self.assertTrue(m.condition(2), mod.__name__)


    def test_div_all_flags_poisoned_both(self):
        for mod in MODULES:
            for code in ("48f7f3",):  # div rbx (idiv shares the poison branch)
                def setup(m):
                    m.regs[mod.RAX] = 100
                    m.regs[mod.RDX] = 0
                    m.regs[mod.RBX] = 7
                m = run(mod, bytes.fromhex(code), setup)
                self.assertEqual(m.regs[mod.RAX], 14, (mod.__name__, code))
                self.assertEqual(m.regs[mod.RDX], 2, (mod.__name__, code))
                for flag in ("cf", "of", "sf", "zf", "af", "pf"):
                    self.assertIsNone(getattr(m, flag),
                                      (mod.__name__, code, flag))
                for cc in (0, 2, 4, 6, 8, 10, 12, 14):
                    with self.assertRaises(mod.Halt,
                                           msg="%s %s cc=%d" % (mod.__name__, code, cc)):
                        m.condition(cc)


if __name__ == "__main__":
    unittest.main()
