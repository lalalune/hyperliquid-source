import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-progress-review-2026-12-11'


class ProgressReview20261211(unittest.TestCase):
    def test_verify_record_registry_and_controls(self):
        r = subprocess.run([sys.executable, str(PACKET / 'verify.py'), '--repo', str(ROOT)],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('3/3 negative controls rejected', r.stdout)


if __name__ == '__main__':
    unittest.main()
