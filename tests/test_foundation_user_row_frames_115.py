"""#115 market identification and cleanup controls for the two user maps."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock

HERE = Path(__file__).resolve().parents[1]/"research/work-items/RE-002-i11364-unwind-sweep-foundation-user-rows"
probe = runpy.run_path(str(HERE/"replay.py"))
SPOT, PERP = probe["SPOT"], probe["PERP"]


class MarketRows(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe["uc"].load_target()
        cls.saved = json.loads((HERE/"records.json").read_bytes())

    def setUp(self):
        self.doc = deepcopy(self.saved)
        self.rows = {(r["model"], r["start"]): r for r in self.doc["rows"]}

    def compare(self):
        return probe["compare"](self.doc, self.image)

    def test_full_pair(self):
        ledger, report = self.compare()
        self.assertEqual(ledger, (HERE/"results.tsv").read_text())
        self.assertEqual(report, json.loads((HERE/"paths.json").read_bytes()))
        self.assertEqual([r.split("\t")[0] for r in ledger.splitlines()[1:]], ["5970100", "597dba0"])
        for a, label, model in [(SPOT, "Spot", "v4"), (PERP, "Perp", "v3")]:
            result = report[hex(a)]
            self.assertEqual(result["literal"], "tuple struct "+label)
            self.assertEqual(result["control"]["model"], model)
            self.assertEqual(len(result["cleanup"]), 8)
            self.assertEqual(len(self.rows["both", a]["relocations"]), 20)

    def test_wrong_market_destructor(self):
        self.rows["both", SPOT]["names"][12] = self.rows["both", PERP]["names"][12]
        with self.assertRaisesRegex(ValueError, "market cleanup"):
            self.compare()

    def test_formatter_swap(self):
        for a, slot, wrong in [(SPOT, 0x649B5F0, 0x53D59D0), (PERP, 0x64A5F78, 0x4D9C150)]:
            image = Mock(wraps=self.image, slots={**self.image.slots, slot: hex(wrong)})
            with self.subTest(market=a), self.assertRaisesRegex(ValueError, "market table"):
                probe["context"](image, a)

    def test_swapped_path(self):
        # Both market readers have the same fixed bytes. Exchange complete
        # direct calls, adjusting the displacement to the new destination.
        for va, off, wrong in [(0x4AD3210, 0x6A3, 0x4944230), (0x48E7150, 0x1E3, 0x59948C0),
                               (0x5918400, 0x44, 0x58C2440), (0x59494A0, 0x2D, 0x5B0B0A0),
                               (SPOT, 0x4FD, 0x5957DF0)]:
            def redirect(start, n):
                code = bytearray(self.image.body(start, n))
                if start == va:
                    code[off+1:off+5] = (wrong-va-off-5).to_bytes(4, "little", signed=True)
                return bytes(code)
            image = Mock(wraps=self.image, slots=self.image.slots, data=self.image.data)
            image.body.side_effect = redirect
            with self.subTest(call=va+off), self.assertRaisesRegex(ValueError, "market call"):
                probe["context"](image, SPOT)

    def test_growth_slot(self):
        image = Mock(wraps=self.image, data=self.image.data, slots={**self.image.slots, 0x64E65E0: "0x0"})
        old = json.loads((probe["PRIOR"]/"records.json").read_bytes())
        with self.assertRaisesRegex(ValueError, "slot target"):
            probe["place"](self.rows["both", PERP], image, old["models"][1], False)

    def test_changed_frame(self):
        row = self.rows["both", PERP]
        row["frame"]["cfa"] = "ff"+row["frame"]["cfa"][2:]
        shared = probe["shared"]
        row["record"] = shared["ledger"].frame_digest(shared["decode"](row["frame"]))
        with self.assertRaisesRegex(ValueError, "frame"):
            self.compare()

    def test_control_must_adjust_value_pointer(self):
        self.rows["v3", PERP]["body"] = self.rows["both", PERP]["body"]
        with self.assertRaisesRegex(ValueError, "control difference"):
            self.compare()

    def test_no_spurious_match_by_name(self):
        self.rows["both", SPOT]["callee_bytes"]["0x4fe"] = 204
        with self.assertRaisesRegex(ValueError, "callee sizes"):
            self.compare()

    def test_operand(self):
        self.rows["both", SPOT]["addends"][0] += 1
        with self.assertRaisesRegex(ValueError, "operand"):
            self.compare()

    def test_duplicate_reader(self):
        self.doc["rows"][1] = self.doc["rows"][0]
        with self.assertRaisesRegex(ValueError, "model coverage"):
            self.compare()

    def test_wrong_target(self):
        self.doc["target_sha256"] = "00"*32
        with self.assertRaisesRegex(ValueError, "target"):
            self.compare()
