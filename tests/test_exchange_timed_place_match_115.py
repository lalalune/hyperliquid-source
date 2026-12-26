"""Timed spot and perp order placement: six complete-function matches of node #115."""
import copy
import importlib.util
import json
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-006-node115-timed-place-match'
spec = importlib.util.spec_from_file_location('timed_place_match_115', PACKET / 'verify.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


def toolchain():
    if shutil.which('rustc') is None:
        return False
    r = subprocess.run(['rustc', '+1.95.0', '--version'], capture_output=True, text=True)
    return r.returncode == 0 and r.stdout.strip() == v.TOOLCHAIN


class TimedPlaceMatch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        cls.blob = (PACKET / 'bodies.bin').read_bytes()
        cls.doc = json.loads((PACKET / 'records.json').read_text())

    def test_match(self):
        self.assertEqual(len(v.check(self.node, self.blob, self.doc)), 9)
        self.assertEqual(sum(r['end'] - r['start'] for r in self.doc['records']), 10941)

    def test_changed_inputs_fail(self):
        with self.assertRaisesRegex(ValueError, 'target digest'):
            v.check(self.node[:-1], self.blob, self.doc)
        for r in self.doc['records']:
            blob = bytearray(self.blob)
            blob[r['source_offset']] ^= 1
            with self.assertRaisesRegex(ValueError, 'body digest'):
                v.check(self.node, bytes(blob), self.doc)
            doc = copy.deepcopy(self.doc)
            row = next(x for x in doc['records'] if x['start'] == r['start'])
            row['source_body_sha256'] = v.sha(bytes(blob)[r['source_offset']:r['source_offset'] + r['end'] - r['start']])
            # The spot and perp ExM bodies serve two copies; whichever is checked first refuses.
            with self.assertRaisesRegex(ValueError, 'body digest|outside relocated fields'):
                v.check(self.node, bytes(blob), doc)
        doc = copy.deepcopy(self.doc)
        doc['records'][3]['destinations'][4] += 1
        with self.assertRaisesRegex(ValueError, 'destinations'):
            v.check(self.node, self.blob, doc)
        doc = copy.deepcopy(self.doc)
        del doc['records'][0]['relocations'][0], doc['records'][0]['destinations'][0]
        with self.assertRaisesRegex(ValueError, 'outside relocated fields'):
            v.check(self.node, self.blob, doc)

    def test_windows(self):
        rows = {w['start']: w for w in v.byte_progress.load_registry(ROOT)['windows']
                if w['target'] == 'node115' and w['start'] in {c[0] for c in v.COPIES}}
        self.assertEqual(len(rows), 6)
        for i, r in enumerate(self.doc['records']):
            w = rows[r['start']]
            self.assertEqual((w['end'], w['component'], w['target_body_sha256']),
                             (r['end'], 'exchange', r['target_body_sha256']))
            self.assertEqual((w['source']['offset'], w['source']['body_sha256'], w['relocations']['pointer']),
                             (r['source_offset'], r['source_body_sha256'], ['records', i, 'relocations']))
            self.assertIn(PACKET.name, w['source']['path'])

    @unittest.skipUnless(toolchain(), 'needs rustc 1.95.0')
    def test_rebuild_and_controls(self):
        self.assertEqual(v.generate(), (self.blob, self.doc))
        self.assertEqual([c[2] for c in v.controls()], [60, 56, 60])


if __name__ == '__main__':
    unittest.main()
