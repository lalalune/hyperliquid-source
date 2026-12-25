"""RE-012 #3927 dec24 wave 12: committed bodies against node #115, with corruption controls."""
import importlib.util
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3927-node-runtime-dec24-wave12'
SPEC = importlib.util.spec_from_file_location('nr_dec24_wave12_verify', PACKET / 'verify.py')
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)


class NodeRuntimeDec24Wave12(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = verify.Elf(verify.TARGET)
        cls.doc, cls.bodies = verify.committed()

    def test_windows_match_and_controls_reject(self):
        blob, records = verify.analyse(self.bodies, self.target)
        self.assertEqual(records, self.doc['records'])
        self.assertEqual((len(records), sum(r['length'] for r in records)), (2, 935))
        result = verify.controls(blob, records, self.target)
        self.assertEqual(result['structural_controls_rejected'], 12)

    def test_changed_body_is_rejected(self):
        body, rows, name = self.bodies['route']
        bad = dict(self.bodies, route=(bytes([body[0] ^ 1]) + body[1:], rows, name))
        with self.assertRaises(SystemExit):
            verify.analyse(bad, self.target)

    def test_changed_jump_table_is_rejected(self):
        body, rows, name = self.bodies['drop']
        rows = [dict(r, cases=r['cases'][:-1] + [0]) if 'cases' in r else r for r in rows]
        with self.assertRaises(SystemExit):
            verify.analyse(dict(self.bodies, drop=(body, rows, name)), self.target)

    def test_lockfile_has_no_registry_entry(self):
        self.assertNotIn('registry+', (PACKET / 'harness/Cargo.lock').read_text())


if __name__ == '__main__':
    unittest.main()
