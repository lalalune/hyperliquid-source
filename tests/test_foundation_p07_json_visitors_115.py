"""Recheck the saved serde_json SeqMap reader window of foundation part 07 against node #115."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-p07-json-state-readers"
SHARD = ROOT / "research/byte-windows/foundation-p07-json-visitors.json"


class JsonSeqMapReader(unittest.TestCase):
    def test_saved_bodies_and_flip_controls(self):
        run = subprocess.run([sys.executable, str(PACKET / "census.py"), "--verify"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_shard_lists_the_census_windows(self):
        census = json.loads((PACKET / "census.json").read_text())
        shard = json.loads(SHARD.read_text())
        self.assertEqual([(w["start"], w["end"]) for w in shard["windows"]],
                         [(w["start"], w["end"]) for w in census["windows"]])

    def test_thread_local_fields_are_named_relaxations(self):
        census = json.loads((PACKET / "census.json").read_text())
        rows = [r for w in census["windows"] for r in w["relocations"] if r["type"] == 22]
        self.assertTrue(rows)
        self.assertTrue(all(r["relaxation"] == "gottpoff-ie-le" for r in rows))


if __name__ == "__main__":
    unittest.main()
