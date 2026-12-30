"""Static map of the node 115 Info API request dispatcher future (no byte credit)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-015-node115-info-api-dispatcher-map"


class InfoApiDispatcherMapTest(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-015-node115-info-api-dispatcher-map/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'dispatcher-map.json', 'inputs.json', 'map.py', 'offline.log', 'registry_check.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_map_and_negative_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "map.py"), "--self-test"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("6 negative controls rejected", run.stdout)
        self.assertIn("PASS: 55 arms, 53 await states each reached by one arm, 56 destructor states", run.stdout)

    def test_map_shape(self):
        m = json.loads((PACKET / "dispatcher-map.json").read_text())
        self.assertEqual([a["arm"] for a in m["arms"] if not a["states"]], [5, 13])
        boxed = [a for a in m["arms"] if a["vtables"]]
        self.assertEqual(len(boxed), 48)
        self.assertEqual(m["drop_states"][0]["actions"], ["jmp 0x29eed70"])


if __name__ == "__main__":
    unittest.main()
