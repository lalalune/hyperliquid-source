"""RE-002 #11364 / RE-004 #3913: unwind records of three rebuilt fees functions of node #115."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-fees-i3913-rebuilt"
BINARY = ROOT / "artifacts/node/115/hl-node"


class FeesUnwind(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11364-unwind-sweep-fees-i3913-rebuilt/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'offline.log', 'packet.py', 'records.json', 'results.tsv'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    @unittest.skipUnless(BINARY.is_file() and BINARY.stat().st_size > 1 << 20, "node 115 binary absent")
    def test_records_and_controls(self):
        p = subprocess.run([sys.executable, "-B", str(PACKET / "packet.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("verified 3 unwind records equal to #115", p.stdout)
        self.assertIn(p.stdout.strip(), (PACKET / "offline.log").read_text())


if __name__ == "__main__":
    unittest.main()
