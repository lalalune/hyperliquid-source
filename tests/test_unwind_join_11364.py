"""RE-002 #11364: one state for each unwind record of node #115."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-i11364-unwind-join'
OWNERS = ROOT / 'research/work-items/RE-001-node115-function-owners/owners.tsv.gz'


def run(*options):
    return subprocess.run([sys.executable, '-B', str(PACKET / 'join.py'), *options], cwd=ROOT, capture_output=True, text=True)


class UnwindJoin(unittest.TestCase):
    def test_list_and_summary_agree(self):
        summary = json.loads((PACKET / 'summary.json').read_text(encoding='utf-8'))
        rows = [line.split('\t') for line in (PACKET / 'open.tsv').read_text(encoding='utf-8').splitlines()[1:]]
        self.assertEqual(sum(v['functions'] for v in summary['all'].values()), 135313)
        for state, want in summary['all'].items():
            some = [r for r in rows if r[2] == state]
            self.assertEqual(len(some), 0 if state.startswith('equal') else want['functions'], state)
            if some:
                self.assertEqual(sum(int(r[3]) for r in some), want['fde_bytes'])
                self.assertEqual(sum(int(r[4]) for r in some), want['table_bytes'])
        self.assertEqual([int(r[0], 16) for r in rows], sorted({int(r[0], 16) for r in rows}))

    @unittest.skipUnless(OWNERS.read_bytes()[:2] == b'\x1f\x8b', 'the owner table is a Git LFS pointer')
    def test_join_runs_on_this_registry(self):
        result = run()                       # A newer registry moves rows; every registered byte must still equal the node.
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        control = run('--self-test')
        self.assertEqual(control.returncode, 0, control.stdout + control.stderr)
        self.assertEqual(control.stdout.count(': rejected as'), 6)
        self.assertEqual(control.stdout.count('one bit changed: rejected'), 2)


if __name__ == '__main__':
    unittest.main()
