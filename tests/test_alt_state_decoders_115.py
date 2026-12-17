"""Replay and negative controls for RE-008-alt-state-decoders."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-008-alt-state-decoders'


def load(packet):
    spec = importlib.util.spec_from_file_location('alt_state_decoders_115', packet / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AltStateDecoders115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load(PACKET)
        cls.doc = cls.mod.verify()      # bytes, extents, digests and one flipped byte per window

    def test_manifest_and_safe_source(self):
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        for src in PACKET.glob('harness/*/src/*.rs'):
            self.assertIn('#![forbid(unsafe_code)]', src.read_text())

    def test_first_party_rows_name_their_record(self):
        plan = json.loads((PACKET / 'plan.json').read_text())
        own = [w for w in self.doc['windows'] if not w['dependency'] and w['component'] != 'foundation']
        self.assertTrue(own)
        for w in own:
            self.assertTrue(any(r['type'] in w['symbol'] and r['component'] == w['component'] for r in plan['records']))
            self.assertGreater(w['operands'].get('constant', 0), 0)

    def test_attribution_needs_the_record_names(self):
        plan = {'crate': 'c', 'records': [{'type': 'R', 'component': 'staking', 'names': ['hot_user']}]}
        symbol = '<rmp_serde::decode::Deserializer<X>>::any_inner::<<c::R as serde_core::de::Deserialize>::deserialize::__Visitor>'
        self.assertEqual(self.mod.attribution(symbol, plan, [b'hot_user']), ('staking', None))
        self.assertEqual(self.mod.attribution(symbol, plan, [b'cold_user']), ('foundation', 'vendored-crates'))

    def test_registered_rows_equal_the_packet(self):
        import byte_progress
        prefix = json.loads((PACKET / 'plan.json').read_text())['prefix']
        rows = {w['start']: w for w in byte_progress.load_registry(ROOT)['windows'] if w['id'].startswith(prefix)}
        for w in self.doc['windows']:
            row = rows.get(w['start'])
            if row is not None and row['source']['path'].startswith(PACKET.relative_to(ROOT).as_posix()):
                self.assertEqual((row['end'], row['source']['body_sha256'], row.get('dependency')),
                                 (w['end'], w['body_sha256'], w['dependency']))


if __name__ == '__main__':
    unittest.main()
