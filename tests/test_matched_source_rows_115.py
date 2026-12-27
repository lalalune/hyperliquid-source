"""Replay of RE-001-node115-matched-source-rows: two stored compiled bodies against node #115, and corrupted copies."""

import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-matched-source-rows"


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 binary required")
class MatchedSourceRows(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("matched_source_rows_verify", PACKET / "verify.py")
        cls.verify = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.verify)
        cls.result, cls.bodies = cls.verify.build()

    def test_records_follow_from_the_stored_bodies(self):
        self.assertEqual(json.dumps(self.result, indent=1) + "\n", (PACKET / "records.json").read_text())
        self.assertEqual([(r["start"], r["length"], r["raw_equal_bytes"], r["relocation_bytes"]) for r in self.result["records"]],
                         [(0x3671530, 489, 458, 32), (0x298A000, 322, 278, 44)])

    def test_every_changed_bit_is_noticed(self):
        self.assertEqual(self.verify.controls(self.bodies), 811)


if __name__ == "__main__":
    unittest.main()
