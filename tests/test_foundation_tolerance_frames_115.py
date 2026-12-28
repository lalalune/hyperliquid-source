"""Node #115 tolerance checks and line counts in one compiler build."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-i11364-unwind-sweep-foundation-tolerance"
probe = runpy.run_path(str(HERE / "replay.py"))


class ToleranceFrames(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe["uc"].load_target()
        cls.saved = json.loads((HERE / "records.json").read_bytes())

    def setUp(self):
        self.doc = deepcopy(self.saved)
        self.rows = {r["start"]: r for r in self.doc["rows"]}

    def test_replay_and_credit(self):
        ledger, report = probe["compare"](self.doc, self.image)
        self.assertEqual(ledger, (HERE / "results.tsv").read_text())
        self.assertEqual(report, json.loads((HERE / "placements.json").read_bytes()))
        self.assertEqual([r.split("\t")[0] for r in ledger.splitlines()[1:]], ["1500e50", "1563bc0"])
        self.assertEqual(len(report["placed"]), 4)
        self.assertEqual(sum(len(r["destinations"]) for r in report["placed"].values()), 75)
        self.assertEqual(len(report["calls"]), 4)
        self.assertNotEqual(report["node_locations"], report["compiler_locations"])

    def test_redirects(self):
        for slot in (0x64E1218, 0x64E0958, 0x64E09D8, 0x64E0960):
            image = Mock(wraps=self.image, slots={**self.image.slots, slot: "0x0"})
            with self.subTest(slot=hex(slot)), self.assertRaisesRegex(ValueError, "call edge"):
                probe["compare"](self.doc, image)

    def test_changed_success_branch(self):
        def changed(a, n):
            data = bytearray(self.image.body(a, n))
            if a == 0x1563BC0 and n == 336:
                data[0x3A] ^= 1
            return bytes(data)
        image = Mock(wraps=self.image, slots=self.image.slots, data=self.image.data)
        image.body.side_effect = changed
        with self.assertRaisesRegex(ValueError, "check branch"):
            probe["context"](probe["lib"]["decoder"](), image, self.rows)

    def test_unrelated_callee(self):
        row = self.rows[0x1563BC0]
        row["names"][row["relocations"].index([50, 9])] = self.rows[0x1502320]["symbol"]
        with self.assertRaisesRegex(ValueError, "compiled call"):
            probe["compare"](self.doc, self.image)

    def test_cache_binding(self):
        self.rows[0x1500E50]["names"][0] += ".second"
        with self.assertRaisesRegex(ValueError, "shared argument cache"):
            probe["compare"](self.doc, self.image)

    def test_displacement(self):
        row = self.rows[0x1563BC0]
        self.assertEqual(row["addends"][0], 20)
        row["addends"][0] = -4
        with self.assertRaisesRegex(ValueError, "relocation"):
            probe["compare"](self.doc, self.image)

    def test_concealed_data_mismatch(self):
        self.rows[0x1563BC0]["locations"][0] = ["base/src/u.rs", 388, 11]
        with self.assertRaisesRegex(ValueError, "compiler locations"):
            probe["compare"](self.doc, self.image)

    def test_missing_controls(self):
        self.doc["controls"].pop()
        with self.assertRaisesRegex(ValueError, "control set"):
            probe["compare"](self.doc, self.image)
