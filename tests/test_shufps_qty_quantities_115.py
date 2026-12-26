import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import qty_map_entry_115  # noqa: E402
import quantities_price_map_115  # noqa: E402

TOOLS = (qty_map_entry_115, quantities_price_map_115)


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


class ShufpsTests(unittest.TestCase):
    def test_decode_no_prefix_0f_c6_is_shufps(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                row = tool.decode(window([0x0F, 0xC6, 0xC1, 0x1B]), 0)
                self.assertEqual((row.op, row.a, row.b, row.target),
                                 ("shufps", ("x", 0), ("x", 1), 0x1B))
                row = tool.decode(window([0x66, 0x0F, 0xC6, 0xC1, 0x01]), 0)
                self.assertEqual(row.op, "shufpd")
                for prefix in (0xF2, 0xF3):
                    with self.assertRaises(tool.EvidenceError):
                        tool.decode(window([prefix, 0x0F, 0xC6, 0xC1, 0x1B]), 0)

    def test_shufps_picks_dest_low_source_high_dwords(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = tool.Machine(None)
                machine.xmm[0] = 0x44444444333333332222222211111111
                machine.xmm[1] = 0xDDDDDDDDCCCCCCCCBBBBBBBBAAAAAAAA
                # imm8 0x1B: dest lanes 3,2 then source lanes 1,0.
                machine.step(tool.Insn(0, 4, "shufps", ("x", 0), ("x", 1),
                                       width=16, target=0x1B))
                self.assertEqual(machine.xmm[0],
                                 0xAAAAAAAA_BBBBBBBB_33333333_44444444)

    def test_shufps_identity_imm8(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = tool.Machine(None)
                machine.xmm[0] = 0x44444444333333332222222211111111
                machine.xmm[1] = 0xDDDDDDDDCCCCCCCCBBBBBBBBAAAAAAAA
                # imm8 0xE4: dest lanes 0,1 then source lanes 2,3.
                machine.step(tool.Insn(0, 4, "shufps", ("x", 0), ("x", 1),
                                       width=16, target=0xE4))
                self.assertEqual(machine.xmm[0],
                                 0xDDDDDDDD_CCCCCCCC_22222222_11111111)


if __name__ == "__main__":
    unittest.main()
