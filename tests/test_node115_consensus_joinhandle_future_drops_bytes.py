import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-008-node115-consensus-joinhandle-future-drops-bytes'
IDS = {
    'node115-fp-re008-joinhandle-future-drop-5a49e90': (0x5a49e90, 0x5a49ece),
    'node115-fp-re008-joinhandle-outer-future-drop-5a42c50': (0x5a42c50, 0x5a42c95),
}


class JoinHandleFutureDropBytes(unittest.TestCase):
    def load(self):
        spec = importlib.util.spec_from_file_location('joinhandle_future_drops_rebuild', PACKET / 'rebuild.py')
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_relocation_qualified_windows_and_destinations(self):
        mod = self.load()
        if not mod.TARGET.exists():
            self.skipTest('node 115 artifact not materialized')
        cmps = mod.check()
        self.assertEqual([(c['bytes'], c['relocation_bytes']) for c in cmps], [(62, 4), (69, 4)])
        for c in cmps:
            self.assertEqual(c['equal_non_relocation_bytes'], c['non_relocation_bytes'])
            self.assertTrue(c['relocation_qualified'])

    def test_records_callers(self):
        recs = json.loads((PACKET / 'records.json').read_text())['records']
        self.assertEqual([(r['start'], r['end']) for r in recs], sorted(IDS.values(), reverse=True))
        self.assertEqual([[c['pc'] for c in r['direct_callers']] for r in recs], [[0x5a7b033], [0x5a7b0b2]])

    def test_registry_rows(self):
        reg = json.loads((ROOT / 'research/byte-windows.json').read_text())
        for wid, (start, end) in IDS.items():
            rows = [w for w in reg['windows'] if w['id'] == wid]
            self.assertEqual(len(rows), 1)
            self.assertEqual((rows[0]['start'], rows[0]['end'], rows[0]['component']), (start, end, 'consensus'))


if __name__ == '__main__':
    unittest.main()
