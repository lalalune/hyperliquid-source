"""Static map of the future chain behind each node 115 Info API request arm (no byte credit)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-015-node115-info-api-query-map"


class InfoApiQueryMapTest(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-015-node115-info-api-query-map/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'map.py', 'offline.log', 'query-map.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_record_and_negative_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "map.py"), "--self-test"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("11 negative controls rejected", run.stdout)
        self.assertIn("PASS: 55 arms, 48 boxed futures, 44 with a wrapper and timed closure, "
                      "22 with a state-pointer reader", run.stdout)

    def test_record_shape(self):
        doc = json.loads((PACKET / "query-map.json").read_text())
        self.assertEqual([a["arm"] for a in doc["arms"] if not a["boxed"]], [5, 13, 14, 23, 24, 30, 48])
        arm = {a["name"]: a for a in doc["arms"]}["userRateLimit"]
        closure = arm["inner"][0]["wrappers"][0]["closures"][0]
        self.assertEqual((closure["fde"], closure["state_readers"][0]["fde"]), ("0x2a3bf20", "0x2b91990"))


if __name__ == "__main__":
    unittest.main()
