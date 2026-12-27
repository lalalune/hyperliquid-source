"""RE-001 #3914. Check both settlement consumers and the caller chain on node #115."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]


class SettlementLevels(unittest.TestCase):
    def test_target_vectors(self):
        path = ROOT / "research/work-items/RE-001-i3914-bole-levels-115/verify.py"
        subprocess.run([sys.executable, str(path)], check=True, cwd=ROOT)
