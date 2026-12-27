"""Negative controls for the two compiled L1VoteStakes key sections."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-008-i3928-vote-stakes-keys"
spec = importlib.util.spec_from_file_location("vote_stakes_keys", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 required")
class StakeKeys(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()
        cls.blob = (HERE / "data.bin").read_bytes()
        cls.doc = json.loads((HERE / "records.json").read_bytes())
        cls.objects = [dict(section=r["input_section"], fields=r["fields"]) for r in cls.doc["records"]]

    def test_replay(self):
        report = v.compare(self.image, self.blob, self.objects)
        self.assertEqual(report, self.doc)
        self.assertEqual([r["address"] for r in report["records"]], [0x5d3f42, 0x5d3f45])

    def test_every_byte_and_truncation(self):
        for i in range(len(self.blob)):
            bad = bytearray(self.blob)
            bad[i] ^= 1
            for wrong in (bad, self.blob[:i] + self.blob[i+1:]):
                with self.assertRaisesRegex(ValueError, "compiled names"):
                    v.compare(self.image, wrong, self.objects)

    def test_swapped_and_divergent_reads(self):
        cases = [self.objects[::-1], copy.deepcopy(self.objects)]
        left, right = cases[1]
        left["fields"][1], right["fields"][1] = right["fields"][1], left["fields"][1]
        for wrong in cases:
            with self.assertRaisesRegex(ValueError, "literal bytes|divergent references"):
                v.compare(self.image, self.blob, wrong)

    def test_missing_or_duplicate_reference(self):
        for i in (0, 1):
            for replacement in ([], [self.objects[i]["fields"][0]] * 2):
                bad = copy.deepcopy(self.objects)
                bad[i]["fields"] = replacement
                with self.assertRaisesRegex(ValueError, "two references"):
                    v.compare(self.image, self.blob, bad)

    def test_sections_must_be_distinct(self):
        wrong = copy.deepcopy(self.objects)
        wrong[1]["section"] = wrong[0]["section"]
        with self.assertRaisesRegex(ValueError, "object sections"):
            v.compare(self.image, self.blob, wrong)

    def test_data_only_change(self):
        bad = bytearray(self.image.data)
        bad[self.image._offset(".rodata", 0x5d3f45)] ^= 1
        with patch.object(self.image, "data", bad), self.assertRaisesRegex(ValueError, "literal bytes"):
            v.compare(self.image, self.blob, self.objects)


if __name__ == "__main__":
    unittest.main()
