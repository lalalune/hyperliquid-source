"""RE-002 #11364: the unwind sections linked again with the node's linker."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-i11364-section-link'


def run(*options):
    return subprocess.run([sys.executable, '-B', str(PACKET / 'layout.py'), *options], cwd=ROOT, capture_output=True, text=True)


def has_linker():
    if not shutil.which('rustc'):
        return False
    root = subprocess.run(['rustc', '+1.95.0', '--print', 'sysroot'], capture_output=True, text=True)
    return root.returncode == 0 and (Path(root.stdout.strip()) / 'lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld').is_file()


class UnwindSectionLink(unittest.TestCase):
    def test_summary_claims_whole_sections(self):
        summary = json.loads((PACKET / 'summary.json').read_text())
        for name, row in summary['sections'].items():
            self.assertEqual(row['bytes'], row['equal_bytes'], name)
        self.assertEqual(sum(summary['bytes_by_origin_when_written'].values()) + 88 + 4 + 417,
                         sum(summary['sections'][s]['bytes'] for s in ('.eh_frame', '.gcc_except_table')))

    @unittest.skipUnless(has_linker(), 'needs the rust-lld of rustc 1.95.0')
    def test_link_gives_the_sections_of_the_node(self):
        result = run()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.count(': rejected'), 3)


if __name__ == '__main__':
    unittest.main()
