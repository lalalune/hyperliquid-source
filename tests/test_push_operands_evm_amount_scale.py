import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_amount_scale as mod  # noqa: E402

TOP = mod.RAM_BASE + 0xF000


def machine(operand):
    m = mod.Machine([(0x1000, "push", (operand,), mod.RET_MAGIC)], None, {})
    m.setreg(mod.RSP, TOP)
    return m


class PushOperandTests(unittest.TestCase):
    def test_push_rsp_stores_pre_decrement_value(self):
        # Intel SDM PUSH rSP: the value pushed is RSP before decrement.
        m = machine(("r", mod.RSP, 8))
        m.run(0x1000)
        self.assertEqual(m.regs[mod.RSP], TOP - 8)
        self.assertEqual(m.load(TOP - 8, 8), TOP)

    def test_push_immediate(self):
        # Decoder forms: ('i', imm, stack) and capstone ('i', imm).
        for operand, want in [(("i", 5, 8), 5), (("i", -5), mod.MASK - 4)]:
            with self.subTest(operand=operand):
                m = machine(operand)
                m.setreg(mod.RBP, 0xDEAD)  # regs[5]: must not be pushed
                m.run(0x1000)
                self.assertEqual(m.regs[mod.RSP], TOP - 8)
                self.assertEqual(m.load(TOP - 8, 8), want)

    def test_push_r16_moves_rsp_by_two(self):
        # 66 50: stack operand size 16, only the low word is stored.
        m = machine(("r", mod.RAX, 2))
        m.setreg(mod.RAX, 0x1122334455667788)
        m.run(0x1000)
        self.assertEqual(m.regs[mod.RSP], TOP - 2)
        self.assertEqual(m.load(TOP - 2, 2), 0x7788)

    def test_push_memory_reads_through_old_rsp(self):
        # FF /6 push [rsp]: addressed through RSP before decrement.
        m = machine(("m", 8, mod.RSP, None, 1, 0))
        m.store(TOP, 8, 0x1122334455667788)
        m.run(0x1000)
        self.assertEqual(m.regs[mod.RSP], TOP - 8)
        self.assertEqual(m.load(TOP - 8, 8), 0x1122334455667788)

    def test_push_unknown_r64_keeps_unknown_bytes(self):
        # Plain push rbp at a body entry: unknown bytes stay unknown.
        m = machine(("r", mod.RBP, 8))
        m.run(0x1000)
        self.assertEqual(m.regs[mod.RSP], TOP - 8)
        lo = TOP - 8 - mod.RAM_BASE
        self.assertEqual(bytes(m.valid[lo:lo + 8]), b"\x00" * 8)


if __name__ == "__main__":
    unittest.main()
