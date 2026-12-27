"""RE-002-node115-alloc-p03-shunt-rows: saved body and registration against node #115 (0x2354d60)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import DEPENDENCY_WAVES, unfilled  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-002-node115-alloc-p03-shunt-rows"


class ShuntRows(unittest.TestCase):
    def test_saved_body_matches_outside_relocations(self):
        p = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--check"], cwd=ROOT,
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("check ok: 11 relocation fields, 0 other differences, caller 0x2784d06", p.stdout)

    def test_registered_window_is_the_packet_window(self):
        shard = json.loads((ROOT / "research/byte-windows/rust-alloc-p03-shunt-rows.json").read_text())
        shard["windows"] = [unfilled(w, DEPENDENCY_WAVES) for w in shard["windows"]]
        doc = json.loads((PACKET / "census.json").read_text())
        self.assertEqual([(w["start"], w["end"], w["component"]) for w in shard["windows"]],
                         [(w["start"], w["end"], w["component"]) for w in doc["windows"]])
        self.assertEqual(shard["windows"][0]["source"]["body_sha256"], doc["windows"][0]["body_sha256"])


if __name__ == "__main__":
    unittest.main()
