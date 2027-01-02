"""Stored replay of four struct readers of the Action decoders (RE-005 #3912)."""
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
PACKETS = ('RE-005-i3912-buffered-deployer-fee', 'RE-005-i3912-buffered-set-global',
           'RE-005-i3912-buffered-vault-modification',
           'RE-005-i3912-json-delayed-action')


@unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').stat().st_size > 1 << 20, 'node #115 is not checked out')
class BufferedStructs(unittest.TestCase):
    def load(self, name):
        packet, cwd, path = ROOT / 'research/work-items' / name, os.getcwd(), list(sys.path)
        os.chdir(ROOT)
        try:
            check = runpy.run_path(str(packet / 'check.py'))['check']
        finally:
            os.chdir(cwd)
            sys.path[:] = path

        def run(document, bodies):
            out = StringIO()
            with redirect_stdout(out):
                check(document, bodies)
            return out.getvalue()
        return packet, run, json.loads((packet / 'comparison.json').read_text(encoding='utf-8')), (packet / 'bodies.bin').read_bytes()

    def test_replay_and_corruptions(self):
        for name in PACKETS:
            with self.subTest(name):
                packet, run, document, bodies = self.load(name)
                self.assertEqual(run(document, bodies), (packet / 'offline.log').read_text(encoding='utf-8'))
                with self.assertRaises(Exception):
                    run(document, bytes([bodies[0] ^ 1]) + bodies[1:])
                for change in ('strings', 'lsda'):
                    wrong = copy.deepcopy(document)
                    if change == 'lsda':
                        row, = wrong['unwind'].values()
                        row['lsda'] = row['lsda'][:-2] + ('00' if row['lsda'][-2:] != '00' else '01')
                    else:
                        for what in wrong['sources'][0]['refers']:
                            if what[0] == 'strings':
                                what[1][0] = what[1][0][:-2] + '00'
                    with self.assertRaises(Exception):
                        run(wrong, bodies)


if __name__ == '__main__':
    unittest.main()
