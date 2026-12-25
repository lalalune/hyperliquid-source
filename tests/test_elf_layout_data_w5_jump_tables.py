"""RE-002 #11364 elf-layout-data w5: .rodata jump tables of matched functions, from their compiled objects."""
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'research/work-items/RE-002-i11364-elf-layout-data-w5-jump-tables/register.py'


def run(*args):
    return subprocess.run([sys.executable, str(SCRIPT), *args], cwd=ROOT, capture_output=True, text=True)


class JumpTableWindows(unittest.TestCase):
    def test_check_reproduces(self):
        out = run('--check')
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertRegex(out.stdout, r'\d+ committed tables \(\d+ B\) verified against the node; files, shard and pins reproduce')

    def test_corruptions_rejected(self):
        out = run('--self-test')
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn('corruptions rejected, uncorrupted control accepted', out.stdout)
        for case in ('case offset moved by one byte', 'one case dropped', 'table placed 4 bytes later',
                     'lea offset moved', 'consumer one byte longer', 'consumer .text window gone',
                     'table covered by another shard', 'the same table twice'):
            self.assertIn(f'rejected: {case}:', out.stdout)


if __name__ == '__main__':
    unittest.main()
