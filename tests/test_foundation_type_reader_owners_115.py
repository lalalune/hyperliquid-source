import csv
import json
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
before = runpy.run_path(str(ROOT / 'research/work-items/RE-001-node115-four-list-owner-moves/owner_moves.py'))['before']  # owners of that packet's rows before it moved them
l1_shared_before = runpy.run_path(str(ROOT / "research/work-items/RE-001-node115-l1-shared-binary-inventory/l1_shared_moves.py"))["before"]  # owners before the moves of that packet
PACKET = ROOT / 'research/work-items/RE-001-node115-foundation-type-reader-owners'


def registry():
    reg = json.loads((ROOT / 'research/byte-windows.json').read_text())
    out = {}
    for p in ['research/byte-windows.json'] + reg.get('shards', []):
        for w in json.loads((ROOT / p).read_text()).get('windows', []):
            if w.get('target') == 'node115':
                out[w['id']] = w
    return out


class TypeReaderOwnersTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.reg = registry()
        cls.moved = list(csv.DictReader((PACKET / 'moved.tsv').open(), delimiter='\t'))
        cls.review = {r['window_id']: r for r in csv.DictReader((PACKET / 'review.tsv').open(), delimiter='\t')}

    def test_replay_matches_committed_review(self):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run([sys.executable, str(PACKET / 'verify.py'), '--out', tmp], check=True, cwd=ROOT,
                           capture_output=True)
            for name in ('review.tsv', 'summary.json'):
                self.assertEqual((Path(tmp) / name).read_text(), (PACKET / name).read_text(), name)

    def test_evm_contract_readers_replay_without_reverting_assets(self):
        mod = runpy.run_path(str(PACKET / 'verify.py'))
        image = mod['ELF'].read_bytes()
        va, off, _ = mod['sections'](image)['.text']

        def read(start, size):
            pos = start - va + off
            return image[pos:pos + size]

        restore = mod['historical_readers']
        for wid in mod['EVM_READERS']:
            live = self.reg[wid]
            old = restore([live], read)[wid]
            self.assertEqual(old, {**live, 'component': 'evm'})
            self.assertEqual(self.review[wid]['types'], 'EvmContract')
            self.assertEqual(self.review[wid]['registered'], old['component'])
            self.assertEqual(live['component'], 'assets')
            self.assertNotIn(wid, {row['window_id'] for row in self.moved})
            for change in ({'component': 'foundation'}, {'dependency': 'rust-core'}, {'id': 'other'}):
                self.assertEqual(restore([{**live, **change}], read), {})
            for change in ({'end': live['end'] + 1}, {'target_body_sha256': '0' * 64}):
                with self.assertRaisesRegex(ValueError, 'changed EvmContract reader'):
                    restore([{**live, **change}], read)

    def test_counts(self):
        s = json.loads((PACKET / 'summary.json').read_text())
        self.assertEqual(s['placeholders_listed'], 490)
        self.assertEqual(s['verdicts'], {'kept: type table rejected in review': 8, 'owner verified': 482})
        self.assertEqual(len(self.moved), 467)

    def test_moved_windows_sit_with_the_type_owner(self):
        # The three GossipPriorityGasAuctionChange readers moved on to action-wire with caller evidence of their own.
        restore = runpy.run_path(str(ROOT / 'research/work-items/RE-012-node115-transport-owner-corrections'
                                     / 'corrections.py'))['restore']
        for r in self.moved:
            w, = restore(before(l1_shared_before([self.reg[r['window_id']]])))
            self.assertEqual(w['component'], r['component'], r['window_id'])
            self.assertNotIn('dependency', {k for k, v in w.items() if v}, r['window_id'])
            self.assertRegex(w['label'], r'\b%s\b' % r['type'], r['window_id'])
            self.assertEqual(self.review[r['window_id']]['verdict'], 'owner verified')
            self.assertEqual(self.review[r['window_id']]['types'], r['type'])

    def test_rejected_types_stay_in_foundation(self):
        kept = [r for r in self.review.values() if r['verdict'].startswith('kept')]
        self.assertEqual({r['types'] for r in kept}, {'Mempool', 'ErrDurGuard'})
        for r in kept:
            self.assertEqual(self.reg[r['window_id']]['component'], 'foundation', r['window_id'])


if __name__ == '__main__':
    unittest.main()
