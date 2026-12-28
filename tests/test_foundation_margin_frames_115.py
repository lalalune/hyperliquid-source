"""Check the two sets of node #115 margin reader functions, constants and cleanup paths."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1]/"research/work-items/RE-002-i11364-unwind-sweep-foundation-margin-readers"
probe = runpy.run_path(str(PACKET/"replay.py"))
cs = probe["cs"]


class MarginFrames(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe["uc"].load_target()
        cls.original = json.loads((PACKET/"records.json").read_bytes())
        cls.md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        cls.md.detail = True

    def setUp(self):
        self.doc = deepcopy(self.original)
        self.rows = {row["start"]: row for row in self.doc["rows"]}
        self.plan = probe["plan"]()

    def compare(self):
        return probe["compare"](self.doc, self.image)

    def test_complete_bodies_and_unwind(self):
        summary, ledger = self.compare()
        self.assertEqual(summary, json.loads((PACKET/"placements.json").read_bytes()))
        self.assertEqual(ledger, (PACKET/"results.tsv").read_text())
        self.assertEqual(sum(n for n, *_ in self.plan.values()), 7629)
        self.assertEqual(sum(len(sites) for _, _, sites, _ in self.plan.values()), 32)
        self.assertEqual([r["size"] for r in summary["secondary"]], [180, 462, 362, 270, 94, 94])
        self.assertEqual([len(bytes.fromhex(self.rows[a]["frame"]["lsda"]))
                          for a in sorted(probe["READERS"])], [61, 57, 73, 61, 73, 57])

    def test_branch_outcomes(self):
        for address, empty, ring, tree in ((0x27773E0, 0x49, 0x34, 0x25), (0x5948670, 0x27, 0x36, 0x29)):
            exits = probe["cleanup"](self.image, self.md, address)
            self.assertEqual(exits, {"0x0": hex(empty), "0x1": hex(ring), "0x40": hex(ring), hex(1 << 63): hex(tree)})

    def test_distinct_row_frames(self):
        first, second = (self.rows[a] for a in probe["ROW"])
        self.assertEqual(first["frame"]["range"], second["frame"]["range"])
        self.assertNotEqual(first["frame"]["cfa"], second["frame"]["cfa"])
        for k in ("frame", "record"):
            second[k] = first[k]
        with self.assertRaisesRegex(ValueError, "frame differs"):
            self.compare()

    def test_misrouted_dispatcher(self):
        self.plan[0x27CE080][2][0] = (0x1923C70, 0x1924168)
        with self.assertRaisesRegex(ValueError, "incoming call"):
            probe["calls"](self.image, self.md, self.plan)

    def test_wrong_constructor_copy(self):
        a = 0x59AFDD0
        self.plan[a][3][4] = 0x2DA0CD0
        with self.assertRaisesRegex(ValueError, "placed body"):
            probe["place"](self.image, self.md, self.plan[a], self.rows[a])

    def test_wrong_conversion_symbol(self):
        a = 0x596F890
        self.rows[a]["names"][5] = self.rows[0x2796500]["names"][5]
        with self.assertRaisesRegex(ValueError, "table conversion"):
            self.compare()

    def test_wrong_row_cleanup(self):
        a = 0x27CE080
        i = self.plan[a][3].index(0x27773E0)
        self.rows[a]["names"][i] = self.rows[0x2779620]["symbol"]
        with self.assertRaisesRegex(ValueError, "row cleanup symbol"):
            self.compare()

    def test_wrong_key_literal(self):
        self.rows[0x2796500]["data"][0] = [b"MarginTableID".hex()]
        with self.assertRaisesRegex(ValueError, "reader literal"):
            self.compare()

    def test_location_changed_column(self):
        data = self.rows[0x2805C20]["data"][1]
        data[0] = data[0][:-8] + (18).to_bytes(4, "little").hex()
        with self.assertRaisesRegex(ValueError, "sequence location"):
            self.compare()

    def test_alias_loss(self):
        self.rows[0x53EA2C0]["aliases"].clear()
        with self.assertRaisesRegex(ValueError, "alias count"):
            self.compare()

    def test_repeated_reader(self):
        self.doc["rows"].append(self.rows[0x59B7A30])
        with self.assertRaisesRegex(ValueError, "repeated"):
            self.compare()


if __name__ == "__main__":
    unittest.main()
