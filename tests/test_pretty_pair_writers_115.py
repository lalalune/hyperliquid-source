"""Controls for the serde_json pretty writers of node #115 (issue #11389)."""
import copy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-pretty-pair-writers"
sys.path.insert(0, str(ROOT / "research/work-items/RE-002-node115-harness-rematch-01/rematch"))
import match  # noqa: E402
import packet  # noqa: E402


class PrettyPairWriters(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads((PACKET / "census.json").read_bytes())

    def test_records(self):
        total = packet.verify(PACKET, self.doc)
        self.assertEqual((total["windows"], total["bytes"], total["raw_equal_bytes"], total["distinct bodies"]), (12, 10608, 9833, 3))
        self.assertNotIn("references different", total)

    def test_changed_body_is_rejected(self):
        bad = copy.deepcopy(self.doc)
        bad["records"][0]["source_offset"] += 1
        with self.assertRaises(ValueError):
            packet.verify(PACKET, bad)

    def test_vendored_copy_is_the_same_file(self):
        node = "/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs"
        self.assertTrue(match.same_file("registry/src/index.crates.io-1949cf8c6b5b557f/serde_json-1.0.152/src/ser.rs", node))
        self.assertFalse(match.same_file("registry/src/index.crates.io-1949cf8c6b5b557f/serde_json-1.0.152/src/de.rs", node))
        self.assertFalse(match.same_file("registry/src/index.crates.io-1949cf8c6b5b557f/rmp-serde-1.3.0/src/ser.rs", node))


if __name__ == "__main__":
    unittest.main()
