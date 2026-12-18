"""Offline object and exception table comparison for the timeout decoder."""
from pathlib import Path
import subprocess
import sys
import unittest


class TimeoutVotesTests(unittest.TestCase):
    def test_timeout_and_cleanup_rebuild(self):
        root = Path(__file__).resolve().parents[1]
        script = root / 'research/work-items/RE-005-node115-serialization-timeout-inline-votes/rebuild.py'
        result = subprocess.run([sys.executable, '-B', script, '--controls'], cwd=root,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('0x2e3c6c0 1183 raw 1124 non-reloc 1123', result.stdout)
        self.assertIn("0x2319ad0 639 raw 639 non-reloc 639 candidates 2", result.stdout)
        self.assertIn("0x5968f10 886 raw 846 non-reloc 842", result.stdout)
        self.assertIn("0x4dbf950 289 raw 265 non-reloc 261", result.stdout)
        self.assertIn("0x5953240 171 raw 164 non-reloc 163", result.stdout)
        self.assertIn("0x2df8ec0 171 raw 163 non-reloc 163", result.stdout)
        self.assertIn("unwind corruptions rejected 6", result.stdout)
        self.assertIn('two builds identical per decoder, 30 corruptions rejected', result.stdout)
