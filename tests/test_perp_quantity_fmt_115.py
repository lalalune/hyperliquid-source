"""Check the three Perp quantity formatters."""
from pathlib import Path
import subprocess
import sys
import unittest


class PerpQuantityFmt(unittest.TestCase):
    def test_replay(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-004-i3908-perp-quantity-fmt"
        log = subprocess.check_output([sys.executable, str(packet / "verify.py")], cwd=root)
        self.assertEqual(log, (packet / "offline.log").read_bytes())
        self.assertEqual(log.splitlines(), [
            b"0x46dcc40 Ntli 0x64e0bc8 ['0x6484800', '0x648ce40']",
            b"0x46dcd10 Ntl 0x64e0a98 ['0x648c6f8']",
            b"0x42167b0 Szi 0x64e0bc8 ['0x648ce60']",
            b'registered 3 594 491 486',
        ])
