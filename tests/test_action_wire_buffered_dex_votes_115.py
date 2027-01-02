"""Stored replay of the buffered SetPerpDex vote readers (RE-005 #3912)."""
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
PACKET = ROOT / 'research/work-items/RE-005-i3912-buffered-dex-vote-match'


@unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').stat().st_size > 1 << 20, 'node #115 is not checked out')
class BufferedDexVotes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cwd, path = os.getcwd(), list(sys.path)
        os.chdir(ROOT)
        try:
            cls.module = runpy.run_path(str(PACKET / 'check.py'))
        finally:
            os.chdir(cwd)
            sys.path[:] = path
        cls.document = json.loads((PACKET / 'comparison.json').read_text(encoding='utf-8'))
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()

    def run_check(self, document, bodies):
        out = StringIO()
        with redirect_stdout(out):
            self.module['check'](document, bodies)
        return out.getvalue()

    def test_replay(self):
        self.assertEqual(self.run_check(self.document, self.bodies), (PACKET / 'offline.log').read_text(encoding='utf-8'))

    def test_changed_body_is_rejected(self):
        changed = bytes([self.bodies[0] ^ 1]) + self.bodies[1:]
        with self.assertRaises(Exception):
            self.run_check(self.document, changed)

    def test_wrong_literal_is_rejected(self):
        document = copy.deepcopy(self.document)
        for what in document['sources'][0]['refers']:
            if what[0] == 'strings':
                what[1][0] = what[1][0][:-2] + '00'
        with self.assertRaises(Exception):
            self.run_check(document, self.bodies)

    def test_wrong_cleanup_table_is_rejected(self):
        document = copy.deepcopy(self.document)
        row = document['unwind']['0x3ad8650']
        row['lsda'] = row['lsda'][:-2] + ('00' if row['lsda'][-2:] != '00' else '01')
        with self.assertRaises(Exception):
            self.run_check(document, self.bodies)


if __name__ == '__main__':
    unittest.main()
