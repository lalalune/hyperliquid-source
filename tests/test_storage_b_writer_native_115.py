"""Offline corruption controls for the uncredited upstream BLAKE3 writer probe."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

P = Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3910-b-writer-native'
spec = importlib.util.spec_from_file_location('writer_native', P / 'verify.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

class WriterNative(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((P / 'records.json').read_text())

    def test_authenticated_negative_result(self):
        v.verify(self.report)
        self.assertEqual(set(self.report['builds']), {'native', 'pure'})
        self.assertEqual([r['length'] for r in self.report['targets']], [300, 316, 260])
        for rows in self.report['builds'].values():
            self.assertEqual(sorted(r['length'] for r in rows), [252, 255, 268])
            roots = [r for r in rows if 'SnapshotRoot' in r['symbol']]
            for row in roots:
                self.assertEqual(bytes.fromhex(row['hex']).count(bytes.fromhex('bea0070000')), 2)
        for row in self.report['targets'][:2]:
            self.assertIn(bytes.fromhex('be98070000'), bytes.fromhex(row['hex']))

    def test_source_bytes_and_truncation(self):
        for rows in self.report['builds'].values():
            for row in rows:
                body = bytearray.fromhex(row['hex'])
                for i in range(len(body)):
                    body[i] ^= 1
                    with self.assertRaises(ValueError): v.authenticate(body, row)
                    body[i] ^= 1
                with self.assertRaises(ValueError): v.authenticate(body[:-1], row)

    def test_relocation_corruption(self):
        report = copy.deepcopy(self.report)
        report['builds']['native'][0]['references'][0]['operand_destination'] ^= 1
        with self.assertRaises(ValueError): v.verify(report)

    def test_wrong_target_extent(self):
        report = copy.deepcopy(self.report)
        report['targets'][2]['length'] = 255
        with self.assertRaises(ValueError): v.verify(report)

    def test_no_credit(self):
        report = copy.deepcopy(self.report)
        report['builds']['pure'][0]['credited'] = True
        with self.assertRaises(ValueError): v.verify(report)

    def test_rr03(self):
        for lock in sorted(P.rglob('Cargo.lock')):
            self.assertNotIn('registry+', lock.read_text())
