import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-008-node115-consensus-qc-error-drop-bytes'


class QcErrorDropBytes(unittest.TestCase):
    def load(self):
        spec = importlib.util.spec_from_file_location('qc_error_drop_rebuild', PACKET / 'rebuild.py')
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_relocation_qualified_window_and_destinations(self):
        mod = self.load()
        if not mod.TARGET.exists():
            self.skipTest('node 115 artifact not materialized')
        cmp = mod.check()
        self.assertEqual((cmp['bytes'], cmp['relocation_bytes']), (92, 8))
        self.assertEqual(cmp['equal_non_relocation_bytes'], cmp['non_relocation_bytes'])
        self.assertTrue(cmp['relocation_qualified'])

    def test_records_and_codegen_unit_control(self):
        rec = json.loads((PACKET / 'records.json').read_text())['records'][0]
        self.assertEqual((rec['start'], rec['end']), (0x59539d0, 0x5953a2c))
        self.assertEqual([c['pc'] for c in rec['direct_callers']], [0x5862cb8, 0x5960000])
        self.assertEqual(rec['control']['codegen_units'], 16)
        self.assertEqual(rec['control']['source_length'], 101)
        self.assertFalse(rec['control']['same_length'])

    def test_registry_row(self):
        reg = json.loads((ROOT / 'research/byte-windows.json').read_text())
        rows = [w for w in reg['windows'] if w['id'] == 'node115-fp-re008-qc-error-drop-59539d0']
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]['start'], rows[0]['end'], rows[0]['component']), (0x59539d0, 0x5953a2c, 'consensus'))


if __name__ == '__main__':
    unittest.main()
