"""RE-004 issue 3913: replay the FeeRateMapSerde rmp newtype writer packet (2 windows, 1156 B)."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-node115-fee-rate-map-newtype-rmp"


class FeeRateMapNewtypeRmpTests(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-node115-fee-rate-map-newtype-rmp/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'offline.log', 'rebuilt.bin', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay(self):
        out = subprocess.run([sys.executable, str(PACKET / "verify.py")], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("2 windows, 1156 bytes relocation-qualified", out)
        self.assertEqual(out.count("'relocation_qualified': True"), 2)


if __name__ == "__main__":
    unittest.main()
