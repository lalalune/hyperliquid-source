"""Check the two flag lifetimes and signed decimal adjustment."""
from pathlib import Path
import subprocess
import sys
import unittest


class SpotScaleFlags(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-node115-residual-spot-product"
        raw = subprocess.check_output([sys.executable, "-B", str(packet / "scale.py")], cwd=root)
        self.assertEqual(raw, (packet / "scale.log").read_bytes())
        self.assertEqual(raw.count(b"rejected 0x"), 18)
        self.assertIn(b"all 256 byte values, 1509 boundary pairs", raw)
        self.assertIn(f"64 1 -> {10**64}\n".encode(), raw)
        self.assertIn(b"77 2 -> None\n78 0 -> None\n", raw)
