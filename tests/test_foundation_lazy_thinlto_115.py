"""RE-001 #3906. Compare complete lazy insertion bodies and reject changed operands."""
import json
from pathlib import Path
import runpy
import unittest

PACKETS = Path(__file__).resolve().parents[1] / "research/work-items"
PR = PACKETS / "RE-001-node115-l1map-lazy-constructors"
RECORD = PACKETS / "RE-001-node115-foundation-lazy-thinlto/records.json"
V = runpy.run_path(str(PACKETS / "RE-001-node115-foundation-file-value/verify.py"))


class LazyThinTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = V["v"]["load_image"]()
        cls.original = json.loads((PR / "comparison.json").read_bytes())
        cls.result = json.loads(RECORD.read_bytes())
        cls.raw = (PR / "rebuilt.bin").read_bytes()

    def check(self, row, prior, source, target):
        start = row["start"]
        self.assertEqual(self.image.exact_fde(start), (start, row["end"]))
        self.assertEqual(V["sha"](source), prior["source_body_sha256"])
        self.assertEqual(V["v"]["compare"](source, target, prior["relocations"]), row["comparison"])
        for edge, field in zip(row["bindings"], prior["relocations"], strict=True):
            self.assertEqual(edge["offset"], field["offset"])
            self.assertEqual(V["v"]["displacement"](target, start, edge["offset"]), edge["destination"])

    def test_complete_methods_and_redirects(self):
        self.assertEqual(self.result["control_lengths"], [259, 279])
        self.assertEqual(self.result["sha256"], V["v"]["shared"]["SHA256"])
        self.assertEqual(self.result["source_sha256"], V["sha"](self.raw))
        self.assertEqual(len(self.raw), 1084)
        self.assertEqual(len(self.result["records"]), 4)
        for row, prior in zip(self.result["records"], self.original["records"], strict=True):
            size = row["end"] - row["start"]
            pos = prior["source_offset"]
            source = self.raw[pos:pos+size]
            target = V["read"](self.image, row["start"], size)
            self.assertEqual(row["comparison"], prior["comparison"])
            self.assertTrue(row["comparison"]["relocation_qualified"])
            self.assertEqual([edge["local_size"] for edge in row["bindings"][1:3]], [2716, 294])
            self.check(row, prior, source, target)
            for offset in [0, *(field["offset"] for field in prior["relocations"])]:
                bad = bytearray(target)
                bad[offset] ^= 1
                with self.subTest(start=hex(row["start"]), offset=offset), self.assertRaises(AssertionError):
                    self.check(row, prior, source, bad)
