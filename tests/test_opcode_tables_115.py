"""Offline checks for RE-011-node115-opcode-tables (#3918)."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-node115-opcode-tables"
NODE = ROOT / "artifacts/node/115/hl-node"
SMOD = 0x432D5C0


@unittest.skipUnless(NODE.exists(), "node #115 binary required")
class OpcodeTables115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, str(PACKET))
        try:
            import shared_bodies
            import tables
        finally:
            sys.path.remove(str(PACKET))
        cls.t, cls.s = tables, shared_bodies
        cls.img, cls.ops = tables.Image(), tables.opcodes()
        cls.rows = tables.handlers(cls.img, cls.ops)
        cls.reg = tables.registry()

    def test_tables_match_the_source(self):
        self.assertEqual(len(self.ops), 154)
        for base in self.t.TABLES:
            r = self.t.check(self.img, base, self.ops)
            self.assertTrue(r["undefined_slots_equal_source"])
            self.assertEqual((r["default_slots"], r["distinct_defined"], r["complete_functions"]), (102, 154, 155))

    def test_controls_fail(self):
        fewer = dict(self.ops)
        del fewer[0x01]
        for base in self.t.TABLES:
            self.assertFalse(self.t.check(self.img, base, fewer)["undefined_slots_equal_source"])
            self.assertFalse(self.t.check(self.img, base + 8, self.ops)["undefined_slots_equal_source"])

    def test_handler_totals(self):
        self.assertEqual((len(self.rows), sum(r[4] - r[3] for r in self.rows)), (483, 130188))

    def test_registered_labels_agree(self):
        agree, bad = self.t.label_check(self.rows, self.reg, self.ops)
        self.assertGreater(agree, 300)
        self.assertEqual(bad, [])

    def test_old_label_is_caught(self):
        reg = dict(self.reg)
        reg[SMOD] = dict(reg[SMOD], label="_ZN16revm_interpreter12instructions10arithmetic4sdiv17h713e5c959061c0f5E")
        self.assertEqual(self.t.label_check(self.rows, reg, self.ops)[1], [("0x432d5c0", "SMOD", "sdiv")])

    def test_smod_and_sdiv_callees(self):
        got = [self.s.targets(self.img, self.reg[a]) for a in (0x432D530, SMOD)]
        self.assertEqual(got, [[(88, 0x4331B10)], [(88, 0x4331CD0)]])
        self.assertIn("i256_div", self.reg[0x4331B10]["label"])
        self.assertIn("i256_mod", self.reg[0x4331CD0]["label"])


if __name__ == "__main__":
    unittest.main()
