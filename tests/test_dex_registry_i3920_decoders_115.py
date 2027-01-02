"""Saved comparisons, attribution and registration of the HIP-3 MessagePack and JSON readers."""
import csv
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(packet):
    spec = importlib.util.spec_from_file_location('dex_decoders_115', packet / 'verify.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


VISITOR = '<alt_state_decode::dex::Hip3Limits as serde_core::de::Deserialize>::deserialize::__Visitor'


class Packet(unittest.TestCase):
    batch = None

    @classmethod
    def setUpClass(cls):
        if cls.batch is None:
            raise unittest.SkipTest('shared checks')
        cls.packet = ROOT / f'research/work-items/RE-007-node115-dex-registry-identity-batch-{cls.batch}'
        cls.tool = load(cls.packet)
        cls.doc = cls.tool.census.verify()      # bytes, extents, digests and one flipped byte per window

    def test_manifest(self):
        for line in (self.packet / 'MANIFEST.sha256').read_text(encoding='utf-8').splitlines():
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((self.packet / rel).read_bytes()).hexdigest(), digest, rel)

    def test_credited_windows_have_a_constant_or_a_credited_caller(self):
        t = self.tool.census.Target()
        own = {w['start']: w for w in self.doc['windows'] if w['component'] == 'dex-registry'}
        self.assertEqual((len(own), sum(w['end'] - w['start'] for w in own.values())), self.own)
        for a, w in own.items():
            if 'called_from' not in w:
                self.assertGreater(w['operands'].get('constant', 0), 0)
                continue
            caller, off = (int(x, 16) for x in w['called_from'].split('+'))
            self.assertTrue(self.tool.is_reader(w['symbol']))
            self.assertLess(off, t.fde[caller] - caller)
            field = int.from_bytes(t.read(caller + off, 4), 'little', signed=True)
            dest = caller + off + 4 + field
            self.assertIn(a, (dest, t.rel.get(dest)))

    def test_library_generics_are_not_readers(self):
        self.assertTrue(self.tool.is_reader(f'<rmp_serde::Deserializer<R>>::any_inner::<{VISITOR}>'))
        self.assertTrue(self.tool.is_reader(f'<{VISITOR} as serde_core::de::Visitor>::visit_seq::<A>'))
        self.assertFalse(self.tool.is_reader('<X>::any_inner::<TupleVisitor<usize, alt_state_decode::dex::Hip3DeployerFeeState>>'))
        self.assertFalse(self.tool.is_reader('core::ptr::drop_in_place::<alt_state_decode::dex::Hip3Schema>'))

    def test_registered_rows_equal_the_packet(self):
        rows = {w['start']: w for w in json.loads((ROOT / 'research/byte-windows/fp-dex-registry.json').read_text(encoding='utf-8'))['windows']
                if w['id'].startswith(f'node115-dex-decode{self.batch}-')}
        self.assertTrue(rows)
        with (ROOT / 'research/work-items/RE-001-node115-function-owners/moved-windows.tsv').open() as f:
            recorded = {r['window_id']: (r['new_component'], r['new_dependency']) for r in csv.DictReader(f, delimiter='\t')}
        moved = set()
        if self.batch == 9:
            att = ROOT / 'research/work-items/RE-007-node115-dex-registry-decode9-attribution/attribution.json'
            moved = {r['start'] for r in json.loads(att.read_text(encoding='utf-8'))['owned']}
        for w in self.doc['windows']:
            if w['start'] in rows:
                row = rows[w['start']]
                orig = row
                while isinstance(orig, dict) and orig['source']['body_sha256'] != w['body_sha256'] and 'prior_candidate' in orig:
                    orig = orig['prior_candidate']
                    self.assertEqual((orig['start'], orig['end'], orig['target_body_sha256']),
                                     (row['start'], row['end'], row['target_body_sha256']))
                self.assertEqual((row['end'], orig['source']['body_sha256']), (w['end'], w['body_sha256']))
                if w['start'] in moved:
                    self.assertEqual((row['component'], row.get('dependency')), ('dex-registry', None), hex(w['start']))
                elif w['dependency']:
                    # A reader of a first-party type may lose the tag, but only by a recorded move.
                    if not row.get('dependency'):
                        self.assertEqual(recorded.get(row['id']), (row['component'], ''), hex(w['start']))
                else:
                    self.assertEqual((row['component'], row.get('dependency')), (w['component'], None), hex(w['start']))


class MessagePackReaders(Packet):
    batch, own = 9, (34, 131089)


class JsonReaders(Packet):
    batch, own = 10, (18, 68034)


class SecondCopies(Packet):
    batch, own = 11, (7, 29638)

    def test_library_rows_are_called_from_a_credited_reader(self):
        for w in self.doc['windows']:
            if w['dependency']:
                self.assertIn('called_from', w)


class ThirdCopies(Packet):
    batch, own = 12, (7, 37354)

    def test_library_rows_are_called_from_a_credited_reader(self):
        for w in self.doc['windows']:
            if w['dependency']:
                self.assertIn('called_from', w)


if __name__ == '__main__':
    unittest.main()
