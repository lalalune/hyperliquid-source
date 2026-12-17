import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / 'research/work-items/RE-001-node115-placed-credit-revert'


def load():
    spec = importlib.util.spec_from_file_location('placed_credit_revert', HERE / 'check.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class PlacedCreditRevert115(unittest.TestCase):
    def test_live_registry_holds_no_withdrawn_placement(self):
        out = load().check()
        self.assertEqual(out['errors'], [])
        self.assertEqual((out['restored'], out['readded'], out['dropped']), (416, 12, 19))
        self.assertEqual(out['restored_raw_equal'], 0)

    def test_detects_a_placed_record(self):
        mod = load()
        import json
        doc = json.loads((HERE / 'ids.json').read_text())
        r = doc['restored'][0]
        packet = doc['withdrawn_packets'][0]
        fake = dict(id=r['id'], start=r['start'], end=r['end'], target='node115',
                    source=dict(path=f'research/work-items/{packet}/linked-code.bin', body_sha256=r['target_body_sha256']))
        out = mod.check(dict(windows=[fake]))
        self.assertIn('placed again ' + r['id'], out['errors'])
        self.assertTrue(any(e.startswith('missing ') for e in out['errors']))


if __name__ == '__main__':
    unittest.main()
