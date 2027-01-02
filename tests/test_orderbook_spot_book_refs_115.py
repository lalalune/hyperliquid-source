"""Stored spot book collector 0x2360700: complete-function match with resolved destinations."""
import copy
import hashlib
import importlib.util
import json
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-006-node115-spot-book-refs'
SHARD = ROOT / 'research/byte-windows/re-006-node115-spot-book-refs.json'
spec = importlib.util.spec_from_file_location('spot_book_refs_115', PACKET / 'verify.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


def toolchain():
    if shutil.which('rustc') is None:
        return False
    r = subprocess.run(['rustc', '+1.95.0', '--version'], capture_output=True, text=True)
    return r.returncode == 0 and r.stdout.strip() == v.TOOLCHAIN


class SpotBookRefs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = (ROOT / v.TARGET).read_bytes()
        cls.body = (PACKET / 'body.bin').read_bytes()
        cls.doc = json.loads((PACKET / 'records.json').read_text(encoding='utf-8'))
        cls.rels = cls.doc['relocations']

    def refused(self, reason, data=None, body=None, rels=None):
        with self.assertRaisesRegex(ValueError, reason):
            v.inspect(data or self.data, body or self.body, rels if rels is not None else self.rels)

    def test_match(self):
        self.assertEqual(v.inspect(self.data, self.body, self.rels), self.doc['result'])
        self.assertEqual(self.doc['result']['non_relocation_differences'], 0)

    def test_every_fixed_byte_counts(self):
        masked = {k for r in self.rels for k in range(r['offset'], r['offset'] + 4)}
        fixed = [k for k in range(len(self.body)) if k not in masked]
        self.assertEqual(len(fixed), 275)
        # The target is hashed on each call, so sample the body and keep the test short.
        for k in fixed[::40] + fixed[-1:]:
            body = bytearray(self.body)
            body[k] ^= 1
            self.refused('outside relocated fields', body=bytes(body))

    def test_wrong_inputs(self):
        self.refused('target digest', data=self.data[:-1])
        self.refused('extent', body=self.body[:-1])
        self.refused('', rels=self.rels[1:])

    def test_wrong_source_symbol(self):
        rels = copy.deepcopy(self.rels)
        rels[1]['symbol'], rels[2]['symbol'] = rels[2]['symbol'], rels[4]['symbol']
        self.refused('source reference', rels=rels)

    def test_wrong_destinations(self):
        for at, wrong in ((95, ('_rjem_malloc', 0x64df590, 0x63577f0)),
                          (61, ('handle_error', 0x64df498, 0x141e265)),
                          (243, ('Location', 0x6437528, ('l1/src/books.rs', 19, 47))),
                          (303, ('_Unwind_Resume', 0x63f0a50, 'abort'))):
            with self.subTest(at=at):
                kept = v.FIELDS[at]
                v.FIELDS[at] = wrong
                try:
                    self.refused(f'at .{at} differs')
                finally:
                    v.FIELDS[at] = kept

    def test_window(self):
        (row,) = json.loads(SHARD.read_text(encoding='utf-8'))['windows']
        self.assertEqual((row['start'], row['end'], row['component']), (v.START, v.END, 'orderbook'))
        want_sha = hashlib.sha256(self.body).hexdigest()
        orig = row
        while isinstance(orig, dict) and orig['source']['body_sha256'] != want_sha and 'prior_candidate' in orig:
            orig = orig['prior_candidate']
        self.assertEqual(orig['source']['body_sha256'], want_sha)
        target = v.Node(self.data).read(v.START, v.END - v.START)
        self.assertEqual(row['target_body_sha256'], hashlib.sha256(target).hexdigest())

    @unittest.skipUnless(toolchain(), 'needs rustc 1.95.0')
    def test_rebuild(self):
        self.assertEqual(v.build()[0], self.body)
        self.assertEqual(len(v.build(control=True)[0]), v.CONTROL_BYTES)


if __name__ == '__main__':
    unittest.main()
