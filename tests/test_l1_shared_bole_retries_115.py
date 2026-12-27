"""RE-001 #3914. Reinterpret the retry vectors and four corruption controls."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]


class RetrySelection(unittest.TestCase):
    def test_target_vectors(self):
        path = ROOT / "research/work-items/RE-001-i3914-bole-retries-115/verify.py"
        subprocess.run([sys.executable, str(path)], check=True, cwd=ROOT)
