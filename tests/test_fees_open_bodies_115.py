"""RE-004 #3913: four open bodies near the fees of node #115 keep their true distance and claim no match."""
import hashlib
import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-i3913-fees-open-bodies"
BINARY = ROOT / "artifacts/node/115/hl-node"


class OpenBodies(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_nothing_is_called_a_match(self):
        rows = json.loads((PACKET / "results.json").read_text())
        self.assertEqual([r["node"] for r in rows], ["0x297b000", "0x237c590", "0x2bed270", "0x4e386d0"])
        for row in rows:
            self.assertFalse(row["equal"], row["node"])
            self.assertGreater(min(row["different"]), 0, row["node"])

    @unittest.skipUnless(BINARY.is_file() and BINARY.stat().st_size > 1 << 20, "node 115 binary absent")
    @unittest.skipUnless(importlib.util.find_spec("capstone"), "capstone absent")
    def test_distances_and_controls(self):
        p = subprocess.run([sys.executable, "-B", str(PACKET / "compare.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(p.stdout, (PACKET / "offline.log").read_text())


if __name__ == "__main__":
    unittest.main()
