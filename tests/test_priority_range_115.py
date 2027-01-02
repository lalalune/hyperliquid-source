"""MIT. Static check of RE-006-node115-priority-range (committed probe bodies vs node 115)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-006-node115-priority-range"


class PriorityRange(unittest.TestCase):
    def test_probe_static_passes(self):
        r = subprocess.run([sys.executable, str(PKT / "probe.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_windows_are_the_matched_bodies(self):
        rows = {r["target"]: r for r in json.loads((PKT / "records.json").read_text(encoding='utf-8'))["rows"]}
        wins = json.loads((PKT / "windows.json").read_text(encoding='utf-8'))["windows"]
        self.assertEqual(sorted(w["start"] for w in wins), [0x4E188F0, 0x57F2E20, 0x57F30A0])
        self.assertEqual(sum(w["end"] - w["start"] for w in wins), 1211)
        self.assertTrue(rows["0x57f2e20"]["raw_equal"] and rows["0x57f30a0"]["raw_equal"])
        self.assertTrue(rows["0x4e188f0"]["relocation_qualified"])
        self.assertEqual(len(rows["0x4e188f0"]["relocations"]), 4)
        self.assertFalse(rows["0x4dce580"]["raw_equal"] or rows["0x4dce580"]["relocation_qualified"])
        self.assertEqual(rows["0x4dce580"]["structural_diff_lines"], 39)

    def test_windows_registered(self):
        reg = json.loads((ROOT / "research/byte-windows.json").read_text(encoding='utf-8'))
        ids = {w["id"] for w in reg["windows"]}
        for shard in reg.get("shards", []):
            ids |= {w["id"] for w in json.loads((ROOT / shard).read_text(encoding='utf-8'))["windows"]}
        for w in json.loads((PKT / "windows.json").read_text(encoding='utf-8'))["windows"]:
            self.assertIn(w["id"], ids)


if __name__ == "__main__":
    unittest.main()
