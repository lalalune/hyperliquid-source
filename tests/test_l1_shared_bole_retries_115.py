"""RE-001 #3914. Retry and reserve selection in node and reconstructed Rust."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]


class RetrySelection(unittest.TestCase):
    def test_target_vectors(self):
        path = ROOT / "research/work-items/RE-001-i3914-bole-retries-115/verify.py"
        subprocess.run([sys.executable, str(path)], check=True, cwd=ROOT)

    def test_paired_reserve_searches(self):
        path = ROOT / "research/work-items/RE-001-i3914-bole-retries-115/compare.py"
        subprocess.run([sys.executable, "-B", str(path)], check=True, cwd=ROOT)

    def test_uncapped_accounting(self):
        path = ROOT / "research/work-items/RE-001-i3914-bole-retries-115/accounting.py"
        subprocess.run([sys.executable, "-B", str(path)], check=True, cwd=ROOT)

    def test_uncapped_accrual(self):
        path = ROOT / "research/work-items/RE-001-i3914-bole-retries-115/accrual.py"
        subprocess.run([sys.executable, "-B", str(path)], check=True, cwd=ROOT)

    def test_uncapped_position_cutoff(self):
        packet = ROOT / "research/work-items/RE-001-i3914-bole-retries-115"
        output = subprocess.check_output([sys.executable, "-B", str(packet / "limit.py")], cwd=ROOT)
        self.assertEqual(output, (packet / "limit.log").read_bytes())
