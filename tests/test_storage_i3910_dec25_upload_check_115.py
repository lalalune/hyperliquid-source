"""RE-009 #3910 dec25 upload check: committed body against node #115, with corruption controls."""
import importlib.util
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3910-storage-dec25-upload-check'
SPEC = importlib.util.spec_from_file_location('storage_dec25_upload_check_verify', PACKET / 'verify.py')
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)


class StorageDec25UploadCheck(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = verify.Elf(verify.TARGET)
        cls.doc, cls.bodies = verify.committed()

    def test_window_matches_and_controls_reject(self):
        blob, records = verify.analyse(self.bodies, self.target)
        self.assertEqual(records, self.doc['records'])
        self.assertEqual([(r['start'], r['length']) for r in records], [(0x50DA0E0, 1500)])
        self.assertEqual(verify.controls(blob, records, self.target)['structural_controls_rejected'], 6)

    def test_changed_body_is_rejected(self):
        body, rows, name = self.bodies['check']
        with self.assertRaises(SystemExit):
            verify.analyse({'check': (bytes([body[0] ^ 1]) + body[1:], rows, name)}, self.target)

    def test_changed_jump_table_is_rejected(self):
        body, rows, name = self.bodies['check']
        rows = [dict(r) for r in rows]
        table = next(r for r in rows if 'cases' in r)
        table['cases'] = table['cases'][1:] + table['cases'][:1]
        with self.assertRaises(SystemExit):
            verify.analyse({'check': (body, rows, name)}, self.target)

    def test_texts_and_constants(self):
        verify.texts(self.doc['records'], self.target)

    def test_lockfile_has_no_registry_entry(self):
        self.assertNotIn('registry+', (PACKET / 'harness/Cargo.lock').read_text())


if __name__ == '__main__':
    unittest.main()
