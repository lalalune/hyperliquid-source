"""Replay and controls for RE-010-alt-exchange-counters-epoch-const."""
import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_alt_state_decoders_115 import Packet  # noqa: E402

PACKET = ROOT / 'research/work-items/RE-010-alt-exchange-counters-epoch-const'
BASE = ROOT / 'research/work-items/RE-008-alt-top-state-trackers'


class ExchangeCountersEpochConst(Packet, unittest.TestCase):
    packet = PACKET

    def test_first_party_rows_name_their_record(self):
        plan = json.loads((PACKET / 'plan.json').read_text(encoding='utf-8'))
        rows = [w for w in self.mod.byte_progress.load_registry(ROOT)['windows']
                if w.get('target') == 'node115' and 'epochconst' not in w['id']]
        for w in self.doc['windows']:
            if w['dependency']:
                continue
            named = [r for r in plan['records'] if r['type'] in w['symbol'] and r['component'] == w['component']]
            self.assertTrue(named, hex(w['start']))
            if 'attribution_basis' not in w:
                self.assertTrue(w['operands'].get('constant', 0) or w['operands'].get('relocated-data', 0), hex(w['start']))
                continue
            # credited through its callers: each must be a census-attributed window of the same record
            calls = [int(x, 16) for x in re.findall(r'callers ((?:0x[0-9a-f]+ ?)+)', w['attribution_basis'])[0].split()]
            self.assertTrue(calls)
            for c in calls:
                owner = [v for v in rows if v['start'] <= c < v['end']]
                self.assertEqual(len(owner), 1, hex(c))
                self.assertFalse(owner[0].get('dependency'))
                self.assertIn('ExchangeCounters as serde_core::de::Deserialize>', owner[0]['label'])
                self.assertEqual(owner[0]['component'], w['component'])

    def test_epoch_const_is_the_only_source_change(self):
        base = (BASE / 'harness/l/src/lib.rs').read_text(encoding='utf-8')
        here = (PACKET / 'harness/l/src/lib.rs').read_text(encoding='utf-8')
        self.assertNotEqual(base, here)
        self.assertIn('fn default() -> Self { Self::UNIX_EPOCH }', here)
        self.assertIn('pub const UNIX_EPOCH: Self', here)
        for rel in ('harness/l/src/exch.rs', 'harness/l/Cargo.toml', 'harness/b/src/main.rs', 'harness/Cargo.toml', 'harness/Cargo.lock'):
            self.assertEqual((BASE / rel).read_bytes(), (PACKET / rel).read_bytes(), rel)

    def test_windows_are_registered_under_this_prefix(self):
        prefix = json.loads((PACKET / 'plan.json').read_text(encoding='utf-8'))['prefix']
        index = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding='utf-8'))
        rows = []
        for s in index['shards']:
            rows += [w for w in json.loads((ROOT / s).read_text(encoding='utf-8'))['windows'] if w['id'].startswith(prefix)]
        self.assertEqual(sorted(w['start'] for w in rows), [w['start'] for w in self.doc['windows']])


if __name__ == '__main__':
    unittest.main()
