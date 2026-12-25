import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import consensus_signer_front_115  # noqa: E402
import node115_consensus_timeout_flow  # noqa: E402

TOOLS = (consensus_signer_front_115, node115_consensus_timeout_flow)
DST = 0xAAAAAAAAAAAAAAAA5555555555555555
SRC = 0x0123456789ABCDEFFEDCBA9876543210


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


class _Image:
    def relative(self):
        return {}


def run(tool, op):
    machine = tool.Machine(_Image())
    machine.xmm[0] = DST
    machine.xmm[3] = SRC
    machine.step(tool.Insn(0, 3, op, ("x", 0), ("x", 3), width=8))
    return machine.xmm[0]


class MovhlpsMovlhpsTests(unittest.TestCase):
    def test_decode_register_forms_are_movhlps_movlhps(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                row = tool.decode(window([0x0F, 0x12, 0xC3]), 0)
                self.assertEqual(row.op, "movhlps")
                self.assertEqual((row.a, row.b), (("x", 0), ("x", 3)))
                row = tool.decode(window([0x0F, 0x16, 0xC3]), 0)
                self.assertEqual(row.op, "movlhps")
                self.assertEqual((row.a, row.b), (("x", 0), ("x", 3)))

    def test_decode_memory_forms_stay_movlps_movhps(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                self.assertEqual(
                    tool.decode(window([0x0F, 0x12, 0x03]), 0).op, "movlps")
                self.assertEqual(
                    tool.decode(window([0x0F, 0x16, 0x03]), 0).op, "movhps")

    def test_movhlps_copies_source_high_to_dest_low(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                self.assertEqual(run(tool, "movhlps"),
                                 0xAAAAAAAAAAAAAAAA0123456789ABCDEF)

    def test_movlhps_copies_source_low_to_dest_high(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                self.assertEqual(run(tool, "movlhps"),
                                 0xFEDCBA98765432105555555555555555)


if __name__ == "__main__":
    unittest.main()
