"""Saved comparisons, attribution and registration of the HIP-3 MessagePack readers."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-007-node115-dex-registry-identity-batch-9'
spec = importlib.util.spec_from_file_location('dex_decoders_115', PACKET / 'verify.py')
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
VISITOR = '<alt_state_decode::dex::Hip3Limits as serde_core::de::Deserialize>::deserialize::__Visitor'


class Decoders(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = tool.census.verify()      # bytes, extents, digests and one flipped byte per window

    def test_manifest(self):
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_credited_windows_have_a_constant_or_a_credited_caller(self):
        t = tool.census.Target()
        own = {w['start']: w for w in self.doc['windows'] if w['component'] == 'dex-registry'}
        self.assertEqual((len(own), sum(w['end'] - w['start'] for w in own.values())), (34, 131089))
        for a, w in own.items():
            if 'called_from' not in w:
                self.assertGreater(w['operands'].get('constant', 0), 0)
                continue
            caller, off = (int(x, 16) for x in w['called_from'].split('+'))
            self.assertTrue(tool.is_reader(w['symbol']))
            self.assertLess(off, t.fde[caller] - caller)
            field = int.from_bytes(t.read(caller + off, 4), 'little', signed=True)
            dest = caller + off + 4 + field
            self.assertIn(a, (dest, t.rel.get(dest)))

    def test_library_generics_are_not_readers(self):
        self.assertTrue(tool.is_reader(f'<rmp_serde::Deserializer<R>>::any_inner::<{VISITOR}>'))
        self.assertTrue(tool.is_reader(f'<{VISITOR} as serde_core::de::Visitor>::visit_seq::<A>'))
        self.assertFalse(tool.is_reader('<X>::any_inner::<TupleVisitor<usize, alt_state_decode::dex::Hip3DeployerFeeState>>'))
        self.assertFalse(tool.is_reader('core::ptr::drop_in_place::<alt_state_decode::dex::Hip3Schema>'))

    def test_registered_rows_equal_the_packet(self):
        rows = {w['start']: w for w in json.loads((ROOT / 'research/byte-windows/fp-dex-registry.json').read_text())['windows']
                if w['id'].startswith('node115-dex-decode9-')}
        self.assertTrue(rows)
        for w in self.doc['windows']:
            if w['start'] in rows:
                row = rows[w['start']]
                self.assertEqual((row['end'], row['source']['body_sha256'], row.get('dependency'), row['component']),
                                 (w['end'], w['body_sha256'], w['dependency'], w['component']))


if __name__ == '__main__':
    unittest.main()
