"""Linux #115. Registration collision, suffix generation and unwind coverage."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-i11364-unwind-sweep-foundation-registration"
probe = runpy.run_path(str(HERE/"replay.py"))


class RegistrationFrames(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = probe["uc"].load_target()
        cls.saved = json.loads((HERE/"records.json").read_bytes())

    def setUp(self):
        self.doc = deepcopy(self.saved)
        self.rows = {r["start"]: r for r in self.doc["rows"] if r["model"] == "joint"}

    def test_exact_records_and_cleanup(self):
        ledger, sites = probe["compare"](self.doc, self.image)
        self.assertEqual(ledger, (HERE/"results.tsv").read_text())
        self.assertEqual(sites, json.loads((HERE/"cleanup.json").read_bytes()))
        self.assertEqual(len(ledger.splitlines()), 4)
        self.assertEqual(sum(len(row["relocations"]) for row in self.rows.values()), 83)
        self.assertEqual([s["pad"] for s in sites[:4]], ["0x1560dff", None, "0x1560dbe", "0x1560db9"])

    def test_calls(self):
        for slot in (0x64E11D8, 0x64E0978):
            image = Mock(wraps=self.image, slots={**self.image.slots, slot: "0x0"})
            with self.subTest(slot=slot), self.assertRaisesRegex(ValueError, "call edge"):
                probe["compare"](self.doc, image)
        self.rows[0x1560AB0]["calls"]["208"] = self.rows[0x1501360]["symbol"]
        with self.assertRaisesRegex(ValueError, "call edge"):
            probe["compare"](self.doc, self.image)

    def test_wrong_landing_pad(self):
        image = Mock(wraps=self.image, slots=self.image.slots)

        def swapped(a):
            frame = self.image.frame(a)
            if a != 0x1560AB0:
                return frame
            return dict(frame, sites=[(p, n, 0x30E if pad == 0x34F else pad, action)
                                      for p, n, pad, action in frame["sites"]])

        image.frame.side_effect = swapped
        with self.assertRaisesRegex(ValueError, "cleanup site"):
            probe["cleanup"](self.rows, image)

    def test_tls_and_field_extent(self):
        row = self.rows[0x1501360]
        for index, (offset, kind) in enumerate(row["relocations"]):
            if kind == 23:
                row["addends"][index] += 8
                with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "operand"):
                    probe["compare"](self.doc, self.image)
                row["addends"][index] -= 8
        row["relocations"].pop()
        with self.assertRaises(ValueError):
            probe["compare"](self.doc, self.image)

    def test_no_credit_for_padding(self):
        padded = next(row for row in self.doc["rows"] if row["model"] == "control")
        self.rows[padded["start"]].update(padded, model="joint")
        with self.assertRaisesRegex(ValueError, "unwind fields"):
            probe["compare"](self.doc, self.image)

    def test_changed_lsda_with_recomputed_digest(self):
        row = self.rows[0x1564620]
        row["frame"]["lsda"] = row["frame"]["lsda"][:-2]+"01"
        shared = probe["shared"]
        row["record"] = shared["ledger"].frame_digest(shared["decode"](row["frame"]))
        with self.assertRaisesRegex(ValueError, "unwind fields"):
            probe["compare"](self.doc, self.image)

    def test_target_extent_and_identity(self):
        self.rows[0x1501360]["body"] += "00"
        with self.assertRaisesRegex(ValueError, "source body"):
            probe["compare"](self.doc, self.image)
        self.doc["target_sha256"] = "00"*32
        with self.assertRaisesRegex(ValueError, "target"):
            probe["compare"](self.doc, self.image)

    def test_incomplete_or_duplicate_set(self):
        row = self.doc["rows"].pop()
        with self.assertRaisesRegex(ValueError, "coverage"):
            probe["compare"](self.doc, self.image)
        self.doc["rows"].extend([row, row])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            probe["compare"](self.doc, self.image)
