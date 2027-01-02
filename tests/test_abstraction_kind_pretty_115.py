"""Stored replay of the pretty AbstractionKind writers (RE-005 #3912)."""
import copy
import json
import os
import runpy
import sys
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-i3912-abstraction-kind-pretty'


@unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').stat().st_size > 1 << 20, 'node #115 is not checked out')
class AbstractionKindPretty(unittest.TestCase):
    def test_replay_and_corruptions(self):
        cwd, path = os.getcwd(), list(sys.path)
        os.chdir(ROOT)
        try:
            check = runpy.run_path(str(PACKET / 'check.py'))['check']
        finally:
            os.chdir(cwd)
            sys.path[:] = path
        document, bodies = json.loads((PACKET / 'comparison.json').read_text(encoding='utf-8')), (PACKET / 'bodies.bin').read_bytes()
        out = StringIO()
        with redirect_stdout(out):
            check(document, bodies)
        self.assertEqual(out.getvalue(), (PACKET / 'offline.log').read_text(encoding='utf-8'))

        def fails(changed, blob=bodies):
            with redirect_stdout(StringIO()), self.assertRaises((AssertionError, ValueError, KeyError)):
                check(changed, blob)
        fails(document, bytes([bodies[0] ^ 1]) + bodies[1:])
        wrong = copy.deepcopy(document)
        table = next(v for s in wrong['sources'] for k, v in s['refers'] if k == 'table')
        table[0], table[1] = table[1], table[0]
        fails(wrong)
        wrong = copy.deepcopy(document)
        name = next(w for s in wrong['sources'] for w in s['refers'] if w[0] == 'bytes')
        name[1] = '00' + name[1][2:]
        fails(wrong)
        wrong = copy.deepcopy(document)
        row = next(iter(wrong['unwind'].values()))
        row['cfi'] = row['cfi'][:-2] + ('01' if row['cfi'][-2:] != '01' else '02')
        fails(wrong)


if __name__ == '__main__':
    unittest.main()
