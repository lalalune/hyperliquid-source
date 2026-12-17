"""RE-006 #3915: the orderbook ownership inventory matches the capture and the registry."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-i3915-orderbook-ownership-inventory"


class OrderbookOwnershipInventory115(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay(self):
        done = subprocess.run([sys.executable, str(PACKET / "inventory.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(done.stdout, (PACKET / "offline.log").read_text().split("\n", 1)[1])


if __name__ == "__main__":
    unittest.main()
