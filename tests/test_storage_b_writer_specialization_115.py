"""Controls for the uncredited upper storage writer experiment."""
import copy
import importlib.util
from pathlib import Path
import unittest
import json

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3910-b-writer-specialization'
spec = importlib.util.spec_from_file_location('writer_specialization', PACKET / 'verify.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class WriterSpecialization(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((PACKET / 'records.json').read_text())

    def test_target_and_source_records(self):
        v.verify(self.report)
        self.assertEqual([r['length'] for r in self.report['targets']], [300,316,260])
        self.assertEqual(sorted(r['length'] for r in self.report['builds']['default']), [300,316,350])
        self.assertEqual(sorted(r['length'] for r in self.report['builds']['inline-write']), [255,300,316])

    def test_each_source_byte_and_truncation(self):
        for rows in self.report['builds'].values():
            for row in rows:
                body = bytearray.fromhex(row['hex'])
                for i in range(len(body)):
                    body[i] ^= 1
                    with self.assertRaises(ValueError):
                        v.authenticate(body,row)
                    body[i] ^= 1
                with self.assertRaises(ValueError):
                    v.authenticate(body[:-1],row)

    def test_wrong_target_extent_and_credit_rejected(self):
        report = copy.deepcopy(self.report)
        report['targets'][2]['length'] = 255
        with self.assertRaises(ValueError):
            v.verify(report)
        report = copy.deepcopy(self.report)
        report['builds']['inline-write'][0]['credited'] = True
        with self.assertRaises(ValueError):
            v.verify(report)
