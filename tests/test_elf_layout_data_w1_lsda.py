"""RE-002 #11364 elf-layout-data w1: .gcc_except_table windows from rebuilt exception tables."""
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'research/work-items/RE-002-i11364-elf-layout-data-w1-lsda/register.py'


def run(*args):
    return subprocess.run([sys.executable, str(SCRIPT), *args], cwd=ROOT, capture_output=True, text=True)


class LsdaWindows(unittest.TestCase):
    def test_check_reproduces(self):
        out = run('--check')
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn('33849 committed tables verified against the node; files, shard and pins reproduce', out.stdout)

    def test_corruptions_rejected(self):
        out = run('--self-test')
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn('5 corruptions rejected, uncorrupted control accepted', out.stdout)


if __name__ == '__main__':
    unittest.main()
