import copy, hashlib, importlib.util, json, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-fde-residual-ledger'
spec = importlib.util.spec_from_file_location('fde_residual_ledger', PACKET / 'ledger.py')
ledger = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ledger)


class FdeResidualLedger115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.summary = json.loads((PACKET / 'summary.json').read_text())
        cls.registry = ledger.load_projection()
        cls.data = (ROOT / ledger.TARGET).read_bytes()
        cls.result, cls.tsv = ledger.classify(cls.data, cls.registry)

    def test_recorded_outputs_reproduce(self):
        saved = dict(self.summary)
        saved.pop('registry')
        self.assertEqual(saved, json.loads(json.dumps(self.result)))
        self.assertEqual((PACKET / 'residual.tsv').read_bytes(), self.tsv)

    def test_projection_matches_pinned_registry_when_history_is_present(self):
        pinned = self.summary['registry']
        if not ledger.commit_available(pinned['commit']):
            self.skipTest('pinned registry commit not in this (shallow) clone')
        blob, full = ledger.load_registry(pinned['commit'])
        self.assertEqual(hashlib.sha256(blob).hexdigest(), pinned['sha256'])
        self.assertEqual(ledger.project(full), ledger.PROJECTION.read_bytes())

    def test_projection_round_trips(self):
        self.assertEqual(ledger.project(self.registry), ledger.PROJECTION.read_bytes())
        self.assertEqual(len(self.registry['windows']), self.summary['registry_node115_windows'])

    def test_every_text_extent_is_classified_once(self):
        classes = self.result['classes']
        self.assertEqual(sum(c['extents'] for c in classes.values()), self.result['text_fde_extents'])
        self.assertEqual(sum(c['bytes'] for c in classes.values()), self.result['text_fde_extent_bytes'])
        self.assertEqual(self.result['text_fde_extents'], self.result['unwind_summary']['unwind_table_entries'])
        self.assertEqual(len(self.tsv.splitlines()) - 1, self.result['uncompared']['extents'])

    def test_removing_a_window_moves_its_extent_to_uncompared(self):
        reg = copy.deepcopy(self.registry)
        exact = {(w['start'], w['end']) for w in reg['windows']}
        victim = next(w for w in reg['windows'] if w.get('dependency') == 'rust-core'
                      and sum((x['start'], x['end']) == (w['start'], w['end']) for x in reg['windows']) == 1)
        reg['windows'] = [w for w in reg['windows'] if w is not victim]
        result, tsv = ledger.classify(self.data, reg)
        size = victim['end'] - victim['start']
        self.assertEqual(result['uncompared']['extents'], self.result['uncompared']['extents'] + 1)
        self.assertEqual(result['uncompared']['bytes'], self.result['uncompared']['bytes'] + size)
        self.assertIn(hex(victim['start']).encode(), tsv)
        self.assertIn((victim['start'], victim['end']), exact)

    def test_unaligned_source_extent_is_not_counted_as_compared(self):
        reg = copy.deepcopy(self.registry)
        w = next(w for w in reg['windows'] if w.get('dependency') == 'rust-alloc' and 'length' not in w['source']
                 and sum((x['start'], x['end']) == (w['start'], w['end']) for x in reg['windows']) == 1)
        w['source']['length'] = w['end'] - w['start'] + 1
        result, tsv = ledger.classify(self.data, reg)
        before, after = self.result['classes'], result['classes']
        self.assertEqual(result['registry_extent_mismatch_windows'], self.result['registry_extent_mismatch_windows'] + 1)
        self.assertEqual(after['exact_window']['extents'], before['exact_window']['extents'] - 1)
        self.assertEqual(after['registered_extent_mismatch_only']['extents'],
                         before['registered_extent_mismatch_only']['extents'] + 1)
        self.assertEqual(tsv, self.tsv)


if __name__ == '__main__':
    unittest.main()
