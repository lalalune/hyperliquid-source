"""Offline object, dispatch and unwind comparison. No captured execution."""
from pathlib import Path
import subprocess
import sys
import unittest


class EnvelopeWriterTests(unittest.TestCase):
    def test_twelve_tag_writer(self):
        root = Path(__file__).resolve().parents[1]
        script = root / 'research/work-items/RE-005-node115-serialization-envelope12-vec/rebuild.py'
        result = subprocess.run([sys.executable, '-B', script, '--controls'], cwd=root,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("0x542cc40 raw 778 of 896 non-reloc equal 760 unique ['0x542cc40']", result.stdout)
        self.assertIn('array 881 u64 881 f64 896', result.stdout)
        self.assertIn('36 code and 12 jump-table mutations rejected', result.stdout)
