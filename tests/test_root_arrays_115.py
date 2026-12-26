"""Check the four-map dispatch tree against the static #115 capture."""
from pathlib import Path
import subprocess
import sys
import unittest


class RootArrays(unittest.TestCase):
    def test_dispatch(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-002-node115-elf-root-constructors"
        log = subprocess.check_output([sys.executable, "-B", str(packet / "arrays.py")], cwd=root)
        self.assertEqual(log, (packet / "arrays.log").read_bytes())
        self.assertEqual(log.count(b"call 0x26304c0"), 4)
        self.assertEqual(log.count(b"rejected 0x"), 8)
