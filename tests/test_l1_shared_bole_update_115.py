"""RE-001 #3914. The direct reserve functions and their quote callers."""
from pathlib import Path
import subprocess
import sys
import unittest


class BoleUpdate(unittest.TestCase):
    def test_direct_and_composed_updates(self):
        root = Path(__file__).resolve().parents[1]
        script = root / "research/work-items/RE-001-i3914-bole-update-115/replay.py"
        subprocess.run([sys.executable, "-B", str(script)], check=True, cwd=root)
