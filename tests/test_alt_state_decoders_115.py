"""Replay and negative controls for the RE-008-alt-*-decoders packets."""
import hashlib
import importlib.util
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / 'research/work-items/RE-008-alt-state-decoders'


def load(packet):
    spec = importlib.util.spec_from_file_location('alt_state_decoders_115', TOOL / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.HERE = packet
    return mod


class Packet:
    packet = None
    unsafe_crates = set()      # harness crates that do not forbid unsafe code

    @classmethod
    def setUpClass(cls):
        cls.mod = load(cls.packet)
        cls.doc = cls.mod.verify()      # bytes, extents, digests and one flipped byte per window

    def test_manifest_and_safe_source(self):
        for line in (self.packet / 'MANIFEST.sha256').read_text().splitlines():
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((self.packet / rel).read_bytes()).hexdigest(), digest, rel)
        roots = [p for n in ('lib.rs', 'main.rs') for p in self.packet.glob(f'harness/*/src/{n}')]
        self.assertTrue(roots)
        lax = {p.parent.parent.name for p in roots if '#![forbid(unsafe_code)]' not in p.read_text()}
        self.assertEqual(lax, self.unsafe_crates)

    def test_first_party_rows_name_their_record(self):
        plan = json.loads((self.packet / 'plan.json').read_text())
        own = [w for w in self.doc['windows'] if not w['dependency'] and w['component'] != 'foundation']
        self.assertTrue(own)
        for w in own:
            named = [r for r in plan['records'] if r['type'] in w['symbol'] and r['component'] == w['component']]
            self.assertTrue(named)
            # hand-written visitors are named through their vtable, derived ones by constants
            kind = 'relocated-data' if any(r.get('visitor') for r in named) else 'constant'
            self.assertGreater(w['operands'].get(kind, 0), 0)

    def test_foundation_rows_have_a_basis(self):
        """Foundation first-party rows name a foundation plan record through their operands, or are L1Map
        methods credited through their own 'duplicate key' constant (census.attribution)."""
        plan = json.loads((self.packet / 'plan.json').read_text())
        own = [w for w in self.doc['windows'] if not w['dependency'] and w['component'] == 'foundation']
        for w in own:
            named = [r for r in plan['records'] if r['type'] in w['symbol'] and r['component'] == 'foundation']
            kind = 'relocated-data' if any(r.get('visitor') for r in named) else 'constant'
            l1map = re.search(r'^<+' + plan['crate'] + r'::([a-z_]+::)*L1Map<', w['symbol'])
            self.assertTrue((named or l1map) and w['operands'].get(kind, 0) > 0, hex(w['start']))

    def test_attribution_needs_the_record_names(self):
        plan = {'crate': 'c', 'records': [{'type': 'R', 'component': 'staking', 'names': ['hot_user']}]}
        symbol = '<rmp_serde::decode::Deserializer<X>>::any_inner::<<c::R as serde_core::de::Deserialize>::deserialize::__Visitor>'
        self.assertEqual(self.mod.attribution(symbol, plan, [b'hot_user']), ('staking', None))
        self.assertEqual(self.mod.attribution(symbol, plan, [b'cold_user']), ('foundation', 'vendored-crates'))

    def test_registered_rows_equal_the_packet(self):
        import byte_progress
        prefix = json.loads((self.packet / 'plan.json').read_text())['prefix']
        rows = {w['start']: w for w in byte_progress.load_registry(ROOT)['windows'] if w['id'].startswith(prefix)}
        for w in self.doc['windows']:
            row = rows.get(w['start'])
            if row is not None and row['source']['path'].startswith(self.packet.relative_to(ROOT).as_posix()):
                self.assertEqual((row['end'], row['source']['body_sha256'], row.get('dependency')),
                                 (w['end'], w['body_sha256'], w['dependency']))


class StateDecoders(Packet, unittest.TestCase):
    packet = TOOL


class StakingDecoders(Packet, unittest.TestCase):
    packet = ROOT / 'research/work-items/RE-008-alt-staking-decoders'


class VoteTrackers(Packet, unittest.TestCase):
    packet = ROOT / 'research/work-items/RE-008-alt-vote-trackers'


class EvmDecoders(Packet, unittest.TestCase):
    packet = ROOT / 'research/work-items/RE-011-alt-evm-decoders'
    unsafe_crates = {'p'}


class EpochRecords(Packet, unittest.TestCase):
    packet = ROOT / 'research/work-items/RE-008-alt-epoch-records'


if __name__ == '__main__':
    unittest.main()
