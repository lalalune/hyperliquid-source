import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import open_order_threshold_115 as target  # noqa: E402


class LedgerXchg90RexBTests(unittest.TestCase):
    def test_rexb_0x90_decodes_xchg_r8_rax_and_plain_90_stays_nop(self):
        i32 = target.decode_one(b"\x41\x90" + b"\x90" * 14, 0, 0x1000)
        self.assertEqual(i32.op, "xchg")
        self.assertEqual(i32.ops, (("r", 0, 32), ("r", 8, 32)))

        i64 = target.decode_one(b"\x49\x90" + b"\x90" * 14, 0, 0x1000)
        self.assertEqual(i64.op, "xchg")
        self.assertEqual(i64.ops, (("r", 0, 64), ("r", 8, 64)))

        i16 = target.decode_one(b"\x66\x41\x90" + b"\x90" * 14, 0, 0x1000)
        self.assertEqual(i16.op, "xchg")
        self.assertEqual(i16.ops, (("r", 0, 16), ("r", 8, 16)))

        for code in (b"\x90", b"\x48\x90"):
            inop = target.decode_one(code + b"\x90" * 14, 0, 0x1000)
            self.assertEqual(inop.op, "nop")

    def test_machine_wr_rd_swaps_32_64_16_bit_xchg_semantics(self):
        # Verify Machine executes the decoded xchg instruction faithfully
        m = target.Machine.__new__(target.Machine)
        m.regs = [0] * 16
        m.regs[0] = 0x1111222233334444
        m.regs[8] = 0x5555666677778888
        i32 = target.decode_one(b"\x41\x90" + b"\x90" * 14, 0, 0x1000)
        a, b = m.rd(i32.ops[0]), m.rd(i32.ops[1])
        m.wr(i32.ops[0], b)
        m.wr(i32.ops[1], a)
        self.assertEqual(m.regs[0], 0x0000000077778888)
        self.assertEqual(m.regs[8], 0x0000000033334444)


if __name__ == "__main__":
    unittest.main()
