"""RE-009 #3910 dec25 gossip-rpc: committed body against node #115, with corruption controls."""
import importlib.util
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3910-storage-dec25-gossip-rpc'
SPEC = importlib.util.spec_from_file_location('storage_dec25_gossip_rpc_verify', PACKET / 'verify.py')
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)


class StorageDec25GossipRpc(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = verify.Elf(verify.TARGET)
        cls.doc, cls.bodies = verify.committed()

    def test_window_matches_and_controls_reject(self):
        blob, records = verify.analyse(self.bodies, self.target)
        self.assertEqual(records, self.doc['records'])
        self.assertEqual(sorted((r['start'], r['length']) for r in records), [(0x5A5AE00, 531), (0x5A60A50, 5096)])
        self.assertEqual(verify.controls(blob, records, self.target)['structural_controls_rejected'], 12)

    def test_changed_body_is_rejected(self):
        body, rows, name = self.bodies['task']
        with self.assertRaises(SystemExit):
            verify.analyse({**self.bodies, 'task': (bytes([body[0] ^ 1]) + body[1:], rows, name)}, self.target)

    def test_wrong_known_callee_is_rejected(self):
        body, rows, name = self.bodies['task']
        rows = [dict(r) for r in rows]
        free = next(r for r in rows if r['symbol'] == '_rjem_sdallocx')
        free['symbol'] = '_Unwind_Resume'
        with self.assertRaises(SystemExit):
            verify.analyse({**self.bodies, 'task': (body, rows, name)}, self.target)

    def test_changed_literal_and_case_are_rejected(self):
        body, rows, name = self.bodies['task']
        for field in ('data', 'cases'):
            bad = [dict(r) for r in rows]
            row = next(r for r in bad if field in r)
            row[field] = ('00' if row[field][:2] != '00' else '01') + row[field][2:] if field == 'data' else row[field][::-1]
            with self.assertRaises(SystemExit):
                verify.analyse({**self.bodies, 'task': (body, bad, name)}, self.target)

    def test_lockfile_has_no_registry_entry(self):
        self.assertNotIn('registry+', (PACKET / 'harness/Cargo.lock').read_text())


if __name__ == '__main__':
    unittest.main()
