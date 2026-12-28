"""Static #3914 digest insert, child destinations, source constants and controls."""
import contextlib
import copy
import io
import json
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-001-i3914-vote-digest-115"
v = runpy.run_path(str(PACKET / "verify.py"))


class VoteDigest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v["uc"].load_target()
        cls.doc = json.loads((PACKET / "records.json").read_bytes())

    def check(self, doc):
        with contextlib.redirect_stdout(io.StringIO()) as log:
            v["verify"](self.image, doc)
        return log.getvalue()

    def test_replay(self):
        self.assertEqual(self.check(self.doc), (PACKET / "replay.log").read_text())

    def test_tracker_alone_has_wrong_iterator(self):
        doc = copy.deepcopy(self.doc)
        doc["iterator"]["0x244be40"] = doc["tracker"]["0x244be40"]
        with self.assertRaisesRegex(ValueError, "extent"):
            self.check(doc)

    def test_indirect_edge(self):
        doc = copy.deepcopy(self.doc)
        row = doc["tracker"]["0x23b5550"]
        field, = [f for f in row["fields"] if f[0] == 350]
        field[3] = doc["tracker"]["0x24c06d0"]["fields"][0][3]
        with self.assertRaisesRegex(ValueError, "call form"):
            self.check(doc)

    def test_redirect_slot(self):
        image = copy.copy(self.image)
        image.slots = dict(self.image.slots)
        image.slots[0x64E5860] = image.slots[0x64E5F38]
        with self.assertRaisesRegex(ValueError, "slot binding"), contextlib.redirect_stdout(io.StringIO()):
            v["verify"](image, self.doc)

    def test_bounds_line(self):
        doc = copy.deepcopy(self.doc)
        row = doc["tracker"]["0x2dc4330"]
        loc, = [r for r in row["data"].values() if isinstance(r, list)]
        loc[0] = loc[0][:32] + "41" + loc[0][34:]
        with self.assertRaisesRegex(ValueError, "Location"):
            self.check(doc)

    def test_opcode_and_frame(self):
        for part, error in (("body", "fixed byte"), ("unwind", "frame")):
            with self.subTest(part=part):
                doc = copy.deepcopy(self.doc)
                row = doc["iterator"]["0x244be40"]
                if part == "body":
                    row["body"] = f"{int(row['body'][:2], 16) ^ 1:02x}" + row["body"][2:]
                else:
                    row["unwind"]["sites"].pop()
                with self.assertRaisesRegex(ValueError, error):
                    self.check(doc)


if __name__ == "__main__":
    unittest.main()
