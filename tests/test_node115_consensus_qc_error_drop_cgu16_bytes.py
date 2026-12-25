import sys
import importlib.util
import json
import unittest
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
<<<<<<< HEAD
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import packet_row  # noqa: E402
=======
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import packet_rows  # noqa: E402
>>>>>>> origin/main
PACKET = ROOT / 'research/work-items/RE-008-node115-consensus-qc-error-drop-cgu16-bytes'


class QcErrorDropCgu16Bytes(unittest.TestCase):
    def load(self):
        spec = importlib.util.spec_from_file_location('qc_error_drop_cgu16_rebuild', PACKET / 'rebuild.py')
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_relocation_qualified_window_and_destinations(self):
        mod = self.load()
        if not mod.TARGET.exists():
            self.skipTest('node 115 artifact not materialized')
        cmps = mod.check()
        self.assertEqual([(c['bytes'], c['relocation_bytes'], c['raw_equal_bytes']) for c in cmps], [(101, 8, 95), (101, 8, 93), (101, 8, 95)])
        for c in cmps:
            self.assertEqual(c['equal_non_relocation_bytes'], c['non_relocation_bytes'])
            self.assertTrue(c['relocation_qualified'])

    def test_records_and_codegen_unit_control(self):
        recs = json.loads((PACKET / 'records.json').read_text())['records']
        self.assertEqual([(r['start'], r['end']) for r in recs], [(0x5a4da30, 0x5a4da95), (0x2dfa490, 0x2dfa4f5), (0x56365d0, 0x5636635)])
        self.assertEqual([len(r['direct_callers']) for r in recs], [11, 21, 6])
        self.assertIn(0x59f979b, [c['pc'] for c in recs[0]['direct_callers']])
        for rec in recs:
            self.assertEqual(rec['control']['codegen_units'], 1)
            self.assertEqual(rec['control']['source_length'], 92)
            self.assertFalse(rec['control']['same_length'])

    def test_registry_rows(self):
        reg = json.loads((ROOT / 'research/byte-windows.json').read_text())
        for i, (wid, start, end) in enumerate([('node115-fp-re008-qc-error-drop-5a4da30', 0x5a4da30, 0x5a4da95),
                                               ('node115-fp-re008-qc-error-drop-2dfa490', 0x2dfa490, 0x2dfa4f5),
                                               ('node115-fp-re008-qc-error-drop-56365d0', 0x56365d0, 0x5636635)]):
            rows = [w for w in reg['windows'] if w['id'] == wid]
            self.assertEqual(len(rows), 1)
            self.assertEqual((rows[0]['start'], rows[0]['end'], rows[0]['component']), (start, end, 'consensus'))
<<<<<<< HEAD
            self.assertEqual(packet_row(rows[0], PACKET.name)['relocations']['pointer'], ['records', i, 'relocations'])
=======
            rows = packet_rows(ROOT, rows, PACKET.name)
            self.assertEqual(rows[0]['relocations']['pointer'], ['records', i, 'relocations'])
>>>>>>> origin/main


if __name__ == '__main__':
    unittest.main()
