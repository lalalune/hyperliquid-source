"""RE-002 #11364 elf-layout-data w2: .eh_frame_hdr entries of rebuilt FDEs."""
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'research/work-items/RE-002-i11364-elf-layout-data-w2-eh-frame-hdr/register.py'


def run(*args):
    return subprocess.run([sys.executable, str(SCRIPT), *args], cwd=ROOT, capture_output=True, text=True)


class EhFrameHdrWindows(unittest.TestCase):
    def test_check_reproduces(self):
        out = run('--check')
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn('102639 committed entries verified against the node; files, shard and pins reproduce',
                      out.stdout)

    def test_corruptions_rejected(self):
        out = run('--self-test')
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn('7 corruptions rejected, uncorrupted control accepted', out.stdout)


if __name__ == '__main__':
    unittest.main()
