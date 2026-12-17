import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-fde-component-ownership'
SPEC = importlib.util.spec_from_file_location('fde_component_ownership_115', PACKET / 'ownership.py')
ownership = importlib.util.module_from_spec(SPEC)
sys.modules['fde_component_ownership_115'] = ownership
SPEC.loader.exec_module(ownership)
sys.modules['ownership'] = ownership  # share one decoded graph with compare_census
CSPEC = importlib.util.spec_from_file_location('compare_census_115', PACKET / 'compare_census.py')
compare_census = importlib.util.module_from_spec(CSPEC)
CSPEC.loader.exec_module(compare_census)


class FdeComponentOwnership115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.live, cls.live_table, cls.graph = ownership.build()
        cls.records = json.loads((PACKET / 'records.json').read_text())
        cls.table = (PACKET / 'location-functions.tsv').read_text()

    def test_target_counts_and_table_reproduce(self):
        ownership.check(self.records, self.table, self.live, self.live_table)

    def test_mutated_records_are_rejected(self):
        self.assertEqual(ownership.controls(self.records, self.table), 5)

    def test_closure_lists_equal_the_independent_decode(self):
        states = {name: row['closure_list']
                  for name, row in self.live['target_data']['components'].items()}
        self.assertNotIn('different', states.values())
        self.assertEqual(sum(state == 'equal' for state in states.values()), 17)

    def test_reassigned_crates_contain_assets_locations(self):
        registry = json.loads((ROOT / 'research/components.json').read_text())
        assets = next(c for c in registry['components'] if c['id'] == 'assets')
        for crate, start in (('src/node115-quantity-notification', '0x4483500'),
                             ('src/node115-quantity-source', '0x446bdd0')):
            self.assertIn(crate, assets['implementation_paths'])
            self.assertEqual(tuple(self.graph['label'][start]), ('anchored', 'assets'))

    def test_caller_rule_is_weaker_than_the_location_rule(self):
        recorded = json.loads((PACKET / 'census-comparison.json').read_text())
        live = compare_census.compare()
        self.assertLessEqual(live['mapped_differently'].items(), recorded['mapped_differently'].items())

        def precision(rule):
            row = live['hold_out'][rule]
            return row['correct'] / sum(row.values())
        self.assertGreater(precision('location: one component'), 0.8)
        self.assertLess(precision('callers: one component'), 0.5)

    def test_caller_rule_propagates_only_from_complete_agreeing_callers(self):
        # 1 and 2 are seeds; 3 is called by 1, 4 by both, 5 by 1 and unknown 9.
        incoming = {3: {1}, 4: {1, 2}, 5: {1, 9}}
        outgoing = compare_census.collections.defaultdict(set, {1: {3, 4, 5}, 2: {4}, 9: {5}})
        label = compare_census.predict({1: 'risk', 2: 'fees'}, {}, {}, incoming, outgoing)
        self.assertEqual(label[3], ('callers', {'risk'}))
        self.assertNotIn(4, label)
        self.assertNotIn(5, label)


if __name__ == '__main__':
    unittest.main()
