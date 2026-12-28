"""RE-002 #11364. #115 map and sequence visitor frame controls."""
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-i11364-unwind-sweep-foundation-visitor-cleanup"
p = runpy.run_path(str(HERE / "replay.py"))
ADDR_MAP, ADDR_SEQ = 0x5983B50, 0x59ABE70


class VisitorCleanup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = p["uc"].load_target()
        cls.old = p["bindings"]()
        cls.resume = p["resume"](cls.image)
        cls.edges = json.loads((HERE / "protected.json").read_bytes())

    def setUp(self):
        self.doc = json.loads((HERE / "records.json").read_bytes())
        self.rows = {r["start"]: r for r in self.doc["rows"]}

    def test_shared_destructors_for_both_representations(self):
        ledger, edges = p["compare"](self.doc, self.image)
        self.assertEqual(ledger, (HERE / "results.tsv").read_text())
        self.assertEqual(edges, self.edges)
        for a in (ADDR_MAP, ADDR_SEQ):
            self.assertEqual([dest for _, _, dest, _, action in edges[hex(a)] if action],
                             ["0x594ceb0", "0x594db20"])

    def test_missing_pending_row(self):
        calls = self.edges[hex(ADDR_MAP)]
        with self.assertRaisesRegex(ValueError, "row and vector drops"):
            p["cleanup"](ADDR_MAP, self.image.body(ADDR_MAP, 979), [c for c in calls if c[0] != 939])

    def test_branch_into_exception_save(self):
        code = bytearray(self.image.body(ADDR_MAP, 979))
        code[945] -= 3
        with self.assertRaisesRegex(ValueError, "join vector cleanup"):
            p["cleanup"](ADDR_MAP, code, self.edges[hex(ADDR_MAP)])

    def test_growth_uses_wrong_landing_pad(self):
        image = Mock(wraps=self.image, slots=self.image.slots, fdes=self.image.fdes, data=self.image.data)

        def frame(a):
            row = self.image.frame(a)
            return dict(row, sites=[(s, n, 952 if pad == 931 else pad, action)
                                    for s, n, pad, action in row["sites"]])

        image.frame.side_effect = frame
        with self.assertRaisesRegex(ValueError, "growth pad"):
            p["place"](self.rows[ADDR_MAP], self.old[ADDR_MAP], image, self.resume)

    def test_incorrect_growth_slot(self):
        image = Mock(wraps=self.image, slots=dict(self.image.slots), fdes=self.image.fdes, data=self.image.data)
        image.slots[0x64E65E8] = "0x43bbb80"
        with self.assertRaisesRegex(ValueError, "indirect callee"):
            p["place"](self.rows[ADDR_SEQ], self.old[ADDR_SEQ], image, self.resume)

    def test_misidentified_map(self):
        self.rows[ADDR_MAP]["symbol"] = self.rows[ADDR_SEQ]["symbol"]
        with self.assertRaisesRegex(ValueError, "visitor identity"):
            p["place"](self.rows[ADDR_MAP], self.old[ADDR_MAP], self.image, self.resume)

    def test_short_frame(self):
        self.rows[ADDR_SEQ]["fde_bytes"] -= 4
        with self.assertRaisesRegex(ValueError, "FDE length"):
            p["place"](self.rows[ADDR_SEQ], self.old[ADDR_SEQ], self.image, self.resume)
