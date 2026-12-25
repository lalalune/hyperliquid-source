"""RE-002 #11364 elf-layout-data w4: .eh_frame and .gcc_except_table windows from rebuilt unwind records."""
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-i11364-elf-layout-data-w4-workspace-unwinds'
SCRIPT = PACKET / 'register.py'


def run(*args, script=SCRIPT):
    return subprocess.run([sys.executable, str(script), *args], cwd=ROOT, capture_output=True, text=True)


class UnwindRebuildWindows(unittest.TestCase):
    def test_check_reproduces(self):
        out = run('--check')
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn('files, shards and pins reproduce', out.stdout)

    def test_corruptions_rejected(self):
        out = run('--self-test')
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn('corruptions rejected, uncorrupted controls accepted', out.stdout)
        for case in ('flipped CFA program byte', 'flipped exception table byte', 'record bound to another function',
                     'another node CIE', 'function .text window gone', 'function .text window one byte longer'):
            self.assertIn(f'rejected: {case}:', out.stdout)

    def test_hdr_check_reproduces(self):
        out = run('--check', script=PACKET / 'hdr.py')
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertRegex(out.stdout, r'\d+ committed entries verified against the node; files, shard and pins reproduce')

    def test_hdr_corruptions_rejected(self):
        out = run('--self-test', script=PACKET / 'hdr.py')
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn('7 corruptions rejected, uncorrupted control accepted', out.stdout)


if __name__ == '__main__':
    unittest.main()
