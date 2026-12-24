import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


def run(op, width, left, right):
    machine = x86_115.Machine(None)
    machine.regs[x86_115.RBX] = left
    machine.unsupported_flags = {"cf", "of", "sf", "zf", "pf"}
    machine.step(x86_115.Insn(0, 3, op, ("r", x86_115.RBX), ("i", right), width=width))
    return machine


class X86AluParityFlagTests(unittest.TestCase):
    def check_pf(self, machine, result):
        self.assertEqual(machine.pf, bin(result & 0xFF).count("1") % 2 == 0)
        self.assertNotIn("pf", machine.unsupported_flags)

    def test_add_sub_pf_from_low_byte(self):
        self.check_pf(run("add", 1, 0x7F, 0x01), 0x80)    # one set bit: odd, PF=0
        self.check_pf(run("add", 4, 0xFF, 0x01), 0x100)   # low byte 0x00: even, PF=1
        self.check_pf(run("sub", 2, 0x0000, 0x0001), 0xFFFF)  # low byte 0xFF: PF=1
        self.check_pf(run("cmp", 8, 5, 5), 0)              # PF=1

    def test_logic_pf_from_low_byte(self):
        self.check_pf(run("and", 1, 0xFF, 0x03), 0x03)    # PF=1
        self.check_pf(run("or", 4, 0x100, 0x01), 0x101)   # low byte 0x01: PF=0
        self.check_pf(run("xor", 2, 0xFFFF, 0xFFFF), 0)   # PF=1
        self.check_pf(run("test", 1, 0x80, 0x80), 0x80)   # PF=0

    def test_condition_reads_pf_after_alu_op(self):
        self.assertTrue(run("add", 1, 0x01, 0x01).condition(0xB))   # jnp: 0x02 has one set bit
        self.assertTrue(run("xor", 1, 0xFF, 0xFF).condition(0xA))   # jp after zero result


if __name__ == "__main__":
    unittest.main()
