"""Stored replay of the buffered oracle price row readers (RE-005 #3912)."""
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
PACKET = ROOT / 'research/work-items/RE-005-i3912-oracle-kind-rows'


@unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').stat().st_size > 1 << 20, 'node #115 is not checked out')
class OracleKindRows(unittest.TestCase):
    def test_replay_and_corruptions(self):
        cwd, path = os.getcwd(), list(sys.path)
        os.chdir(ROOT)
        try:
            check = runpy.run_path(str(PACKET / 'check.py'))['check']
        finally:
            os.chdir(cwd)
            sys.path[:] = path

        def run(document, bodies):
            out = StringIO()
            with redirect_stdout(out):
                check(document, bodies)
            return out.getvalue()
        document = json.loads((PACKET / 'comparison.json').read_text(encoding='utf-8'))
        bodies = (PACKET / 'bodies.bin').read_bytes()
        self.assertEqual(run(document, bodies), (PACKET / 'offline.log').read_text(encoding='utf-8'))
        with self.assertRaises(Exception):
            run(document, bytes([bodies[0] ^ 1]) + bodies[1:])
        wrong = copy.deepcopy(document)
        row = wrong['unwind']['0x2682720']
        row['lsda'] = row['lsda'][:-2] + ('00' if row['lsda'][-2:] != '00' else '01')
        with self.assertRaises(Exception):
            run(wrong, bodies)


if __name__ == '__main__':
    unittest.main()
