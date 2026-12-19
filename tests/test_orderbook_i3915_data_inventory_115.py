"""RE-006 #3915: the orderbook data inventory matches the capture, and damaged vtable headers are refused."""
import hashlib
import struct
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-i3915-orderbook-data-inventory"
sys.path.insert(0, str(PACKET))
import data  # noqa: E402


class OrderbookDataInventory115(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay(self):
        done = subprocess.run([sys.executable, str(PACKET / "data.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(done.stdout, (PACKET / "offline.log").read_text().split("\n", 1)[1])

    def test_slots_replay(self):
        done = subprocess.run([sys.executable, str(PACKET / "slots.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(done.stdout, (PACKET / "slots.log").read_text().split("\n", 1)[1])

    def test_coverage_replay(self):
        done = subprocess.run([sys.executable, str(PACKET / "coverage.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(done.stdout, (PACKET / "coverage.log").read_text().split("\n", 1)[1])

    def test_vtable_controls(self):
        base, words, starts = 0x1000, [0, 24, 8, 0] + [0] * 8, {0x500, 0x600}
        good = {base: 0x500, base + 24: 0x600}

        def run(values, relative):
            return data.vtable(struct.pack("<12Q", *values), 0, relative, starts, base, base + 32)

        self.assertEqual(run(words, good), (24, 8, 0x500, [0x600]))
        self.assertIsNone(run([0, 24, 3] + words[3:], good))
        self.assertIsNone(run([0, 25, 8] + words[3:], good))
        self.assertIsNone(run(words, {base: 0x501, base + 24: 0x600}))
        self.assertIsNone(run(words, {base: 0x500, base + 24: 0x601}))
        self.assertIsNone(run(words, {**good, base + 8: 0x600}))


if __name__ == "__main__":
    unittest.main()
