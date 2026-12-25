"""RE-009 #3910 dec25 nv-reader: committed body against node #115, with corruption controls."""
import importlib.util
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3910-storage-dec25-nv-reader'
SPEC = importlib.util.spec_from_file_location('storage_dec25_nv_reader_verify', PACKET / 'verify.py')
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)


class StorageDec25NvReader(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = verify.Elf(verify.TARGET)
        cls.doc, cls.bodies = verify.committed()

    def test_window_matches_and_controls_reject(self):
        blob, records = verify.analyse(self.bodies, self.target)
        self.assertEqual(records, self.doc['records'])
        self.assertEqual([(r['start'], r['length']) for r in records], [(0x5A806F0, 3732)])
        self.assertEqual(verify.controls(blob, records, self.target)['structural_controls_rejected'], 6)

    def test_changed_body_is_rejected(self):
        body, rows, name = self.bodies['reader']
        with self.assertRaises(SystemExit):
            verify.analyse({'reader': (bytes([body[0] ^ 1]) + body[1:], rows, name)}, self.target)

    def test_wrong_known_callee_is_rejected(self):
        body, rows, name = self.bodies['reader']
        rows = [dict(r) for r in rows]
        free = next(r for r in rows if r['symbol'] == '_rjem_sdallocx')
        free['symbol'] = '_Unwind_Resume'
        with self.assertRaises(SystemExit):
            verify.analyse({'reader': (body, rows, name)}, self.target)

    def test_changed_literal_and_case_are_rejected(self):
        body, rows, name = self.bodies['reader']
        for field in ('data', 'cases'):
            bad = [dict(r) for r in rows]
            row = next(r for r in bad if field in r)
            row[field] = ('00' if row[field][:2] != '00' else '01') + row[field][2:] if field == 'data' else row[field][::-1]
            with self.assertRaises(SystemExit):
                verify.analyse({'reader': (body, bad, name)}, self.target)

    def test_lockfile_has_no_registry_entry(self):
        self.assertNotIn('registry+', (PACKET / 'harness/Cargo.lock').read_text())


if __name__ == '__main__':
    unittest.main()
