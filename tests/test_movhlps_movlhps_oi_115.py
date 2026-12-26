import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_cap_predicate_115  # noqa: E402
import oi_fold_scale_115  # noqa: E402

TOOLS = (oi_cap_predicate_115, oi_fold_scale_115)
DEST = 0x44444444333333332222222211111111
SRC = 0xDDDDDDDDCCCCCCCCBBBBBBBBAAAAAAAA


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


class MovhlpsMovlhpsTests(unittest.TestCase):
    def test_decode_register_and_memory_forms(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                row = tool.decode(window([0x0F, 0x12, 0xC1]), 0)
                self.assertEqual((row.op, row.a, row.b),
                                 ("movhlps", ("x", 0), ("x", 1)))
                row = tool.decode(window([0x0F, 0x16, 0xC1]), 0)
                self.assertEqual((row.op, row.a, row.b),
                                 ("movlhps", ("x", 0), ("x", 1)))
                row = tool.decode(window([0x0F, 0x12, 0x00]), 0)
                self.assertEqual(row.op, "movlps")
                self.assertEqual(row.b[0], "m")
                row = tool.decode(window([0x0F, 0x16, 0x00]), 0)
                self.assertEqual(row.op, "movhps")
                self.assertEqual(row.b[0], "m")
                for prefix in (0x66, 0xF2, 0xF3):
                    for opcode in (0x12, 0x16):
                        with self.assertRaises(tool.EvidenceError):
                            tool.decode(window([prefix, 0x0F, opcode, 0xC1]), 0)

    def test_movhlps_and_movlhps_preserve_other_qword(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = tool.Machine(None)
                machine.xmm[0] = DEST
                machine.xmm[1] = SRC
                machine.step(tool.Insn(0, 3, "movhlps", ("x", 0), ("x", 1),
                                       width=8))
                self.assertEqual(machine.xmm[0],
                                 0x4444444433333333DDDDDDDDCCCCCCCC)
                machine.xmm[0] = DEST
                machine.step(tool.Insn(0, 3, "movlhps", ("x", 0), ("x", 1),
                                       width=8))
                self.assertEqual(machine.xmm[0],
                                 0xBBBBBBBBAAAAAAAA2222222211111111)

    def test_movlps_and_movhps_load_m64_preserving_other_qword(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = tool.Machine(None)
                machine.regs[0] = tool.HEAP_BASE
                machine.memory.write(tool.HEAP_BASE, 8,
                                     0x0123456789ABCDEF)
                operand = ("m", 0, None, 1, 0, False)
                machine.xmm[0] = DEST
                machine.step(tool.Insn(0, 3, "movlps", ("x", 0), operand,
                                       width=8))
                self.assertEqual(machine.xmm[0],
                                 0x44444444333333330123456789ABCDEF)
                machine.xmm[0] = DEST
                machine.step(tool.Insn(0, 3, "movhps", ("x", 0), operand,
                                       width=8))
                self.assertEqual(machine.xmm[0],
                                 0x0123456789ABCDEF2222222211111111)


if __name__ == "__main__":
    unittest.main()
