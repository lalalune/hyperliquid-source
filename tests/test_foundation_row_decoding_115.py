"""RE-002 #11364. Frame and operand checks for #115 MessagePack readers."""
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-i11364-unwind-sweep-foundation-row-decoding"
p = runpy.run_path(str(HERE / "replay.py"))


class RowDecoding(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = p["uc"].load_target()

    def setUp(self):
        self.doc = json.loads((HERE / "records.json").read_text())

    def test_complete_records(self):
        self.assertEqual(p["compare"](self.doc, self.image), (HERE / "results.tsv").read_text())

    def test_padding_is_significant(self):
        control = self.doc["control"][0]
        control["frame"]["cfa"] = control["frame"]["cfa"][:-8]
        control["fde_bytes"] -= 4
        with self.assertRaisesRegex(ValueError, "CFA control"):
            p["compare"](self.doc, self.image)

    def test_wrong_integer_decoder(self):
        wide, narrow = self.doc["rows"]
        wide["names"][3] = narrow["names"][3]
        with self.assertRaisesRegex(ValueError, "integer type"):
            p["compare"](self.doc, self.image)

    def test_changed_grow_operand(self):
        self.doc["rows"][1]["addends"][4] += 1
        with self.assertRaisesRegex(ValueError, "operand binding"):
            p["compare"](self.doc, self.image)

    def test_shortened_frame(self):
        self.doc["rows"][0]["fde_bytes"] -= 4
        with self.assertRaisesRegex(ValueError, "source FDE length"):
            p["compare"](self.doc, self.image)

    def test_key_failure_cannot_drop_the_pending_key(self):
        image = Mock(wraps=self.image, data=self.image.data, slots=self.image.slots,
                     fdes=self.image.fdes, secs=self.image.secs)

        def frame(a):
            row = self.image.frame(a)
            if a != p["U64"]:
                return row
            return dict(row, sites=[(197, 19, 755, 0), *row["sites"][1:]])

        image.frame.side_effect = frame
        with self.assertRaisesRegex(ValueError, "cleanup sites"):
            p["compare"](self.doc, image)
