"""Disambiguate the two equal cancellation bodies using the collection call."""
import copy
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import unfilled  # noqa: E402
HERE = ROOT/'research/work-items/RE-005-i3912-cancel-by-cloid-writer'
spec = importlib.util.spec_from_file_location('cloid_binding', HERE/'check.py')
proof = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proof)


class CancellationBinding(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.read = staticmethod(proof.native())
        cls.record = json.loads((HERE/'binding.json').read_bytes())

    def test_replay_and_rejected_competitor(self):
        r = self.record
        self.assertEqual(proof.binding(self.read, r['builds']), r)
        self.assertEqual(r['observed']['equal_non_relocation_bytes'], 497)
        self.assertEqual(r['observed']['raw_equal_bytes'], 499)
        self.assertEqual((r['start'], r['end']), (0x46c9950, 0x46c9b65))
        shard = json.loads((ROOT/'research/byte-windows/fp-action-wire.json').read_bytes())
        w, = [unfilled(x) for x in shard['windows'] if x['target'] == 'node115' and x['start'] == r['start']]
        self.assertEqual(w['end'], r['end'])
        self.assertEqual(w['target_body_sha256'], r['target_body_sha256'])
        self.assertIn('CancelByCloidAction', w['label'])
        self.assertEqual(ROOT/w['evidence'], HERE/'binding.json')
        self.assertEqual(w['relocations'], {'path': w['evidence'], 'pointer': ['relocations']})
        source = w['source']
        self.assertEqual(ROOT/source['path'], HERE/'payload.hex')
        self.assertEqual(source['offset'], 0)
        body = bytes.fromhex((HERE/'payload.hex').read_text(encoding='utf-8'))
        self.assertEqual(body.hex(), r['builds'][0]['CancelByCloid']['caller'])
        self.assertEqual(source['body_sha256'], proof.digest(body))
        old = w['prior_candidate']
        self.assertEqual(old['source']['body_sha256'], source['body_sha256'])
        self.assertEqual(old['label'], 'Serialize for CancelAction')
        self.assertEqual(old['start'], w['start'])
        self.assertEqual(old['id'], 'node115-alt-action-serialize-46c9950')

    def test_crossing_the_two_collections_fails(self):
        with self.assertRaisesRegex(ValueError, "expected both layouts"):
            proof.binding(self.read, [self.record["builds"][0]] * 2)
        for i in range(2):
            for field in ('symbol', 'collection_symbol', 'collection', 'items'):
                rows = copy.deepcopy(self.record['builds'])
                rows[i]['CancelByCloid'][field] = rows[i]['Cancel'][field]
                with self.assertRaisesRegex(ValueError, 'compiler type|collection'):
                    proof.binding(self.read, rows)

    def test_changed_direct_call_fails_despite_mask(self):
        def changed(start, size):
            buf = bytearray(self.read(start, size))
            if start == 0x46c9950:
                buf[176] ^= 1
            return bytes(buf)

        with self.assertRaisesRegex(ValueError, 'wrong collection'):
            proof.binding(changed, self.record['builds'])
