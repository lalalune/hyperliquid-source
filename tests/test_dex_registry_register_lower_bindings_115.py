"""Lower register FDE: offline source replay and exact relocation/data controls."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-007-i3920-register-lower-bindings'


class RegisterLowerBindings115(unittest.TestCase):
    def test_two_clean_builds_and_all_destination_controls(self):
        run = subprocess.run([sys.executable, str(PACKET / 'verify.py')], cwd=ROOT,
                             text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertEqual(run.returncode, 0, run.stdout)
        self.assertIn('27 controls rejected', run.stdout)
        self.assertIn('no added window', run.stdout)


if __name__ == '__main__':
    unittest.main()
