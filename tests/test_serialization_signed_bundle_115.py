"""Static comparisons for the signed header and shared byte vector."""
from pathlib import Path
import subprocess
import sys
import unittest


class SignedBundleTests(unittest.TestCase):
    def test_signed_bundle(self):
        root = Path(__file__).resolve().parents[1]
        script = root / 'research/work-items/RE-005-node115-serialization-signed-bundle/rebuild.py'
        result = subprocess.run([sys.executable, '-B', script, '--controls'], cwd=root,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("0x5b56660 raw 712 of 748 unique ['0x5b56660'] non-reloc 708", result.stdout)
        self.assertIn("direct signed decode 718", result.stdout)
        self.assertIn("ten destination corruptions rejected", result.stdout)
