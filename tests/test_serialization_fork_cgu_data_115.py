"""RE-005 #3929: bincode-fork CGU data sections registered as node #115 data windows."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-serialization-fork-cgu-data"
sys.path.insert(0, str(ROOT / "tools"))


class SerializationForkCguData115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-node115-serialization-fork-cgu-data/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'data.bin', 'data.py', 'offline.log', 'register.py', 'windows.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "data.py")], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("PASS", out)
        doc = json.loads((PACKET / "windows.json").read_text())
        self.assertEqual(doc["summary"]["bytes"], 1105)
        self.assertEqual(doc["summary"]["sections"], 58)
        self.assertEqual(doc["controls"]["bit_flips"], 1105)

    def test_registered_data_windows(self):
        import byte_progress
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
        mine = [r for r in coverage["data_windows"] if r["id"].startswith("node115-serialization-fork-cgu-data-")]
        self.assertEqual([(r["start"], r["end"]) for r in mine],
                         [(0x46A86C, 0x46AA2D), (0x46AA30, 0x46AA98), (0x6403148, 0x64032C8),
                          (0x64032C8, 0x64032E8), (0x64032E8, 0x6403370)])
        self.assertTrue(all(r["raw_equal"] and r["relocation_qualified"] and r["component"] == "serialization"
                            for r in mine))
        self.assertEqual([r.get("dependency") for r in mine], [None, None, None, "rust-std", None])
        self.assertEqual(sum(r["relocation_bytes"] for r in mine), 28 * 8)


if __name__ == "__main__":
    unittest.main()
