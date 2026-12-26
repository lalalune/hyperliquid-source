"""RE-004 #3913: second witnesses for fees relocation fields that were only read from #115."""
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-i3913-fees-named-callees"
sys.path[:0] = [str(PACKET), str(ROOT / "tools")]
import agreement  # noqa: E402


class NamedCallees(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / "agreement.json").read_text())

    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'agreement.json', 'agreement.py', 'offline.log'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_witnesses_and_counts(self):
        count = agreement.check(self.doc)
        self.assertEqual((count["same address"], count["equal code"], count["other code"]), (560, 185, 51))

    def test_controls(self):
        refused = agreement.self_test(self.doc)
        self.assertEqual(set(refused), {"moved destination", "other name", "other record"})
        self.assertGreater(min(refused.values()), 50)

    def test_a_copy_of_the_window_is_no_witness(self):
        image = agreement.engine.Image()
        _, start, _, final, *_ = self.doc["fields"][0]
        size = image.starts[start]
        self.assertIsNone(agreement.verdict(image, start, final, start + 0x100000, start + 0x100000 + size, final))


if __name__ == "__main__":
    unittest.main()
