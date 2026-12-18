"""Controls for the uncredited upper storage writer experiment."""
import copy
import importlib.util
from pathlib import Path
import unittest
import json

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3910-b-writer-abi'
spec = importlib.util.spec_from_file_location('writer_abi', PACKET / 'verify.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class WriterAbi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((PACKET / 'records.json').read_text())

    def test_target_and_source_records(self):
        v.verify(self.report)
        self.assertEqual([r['length'] for r in self.report['targets']], [300,316,260])
        self.assertEqual(sorted(r['length'] for r in self.report['builds']['unit']), [255,300,316])
        self.assertEqual(sorted(r['length'] for r in self.report['builds']['return-self']), [255,300,316])

    def test_codegen_sweep(self):
        builds = self.report['builds']
        self.assertEqual(set(builds), {'unit', 'return-self', 'return-self-cgu1', 'return-self-cgu8', 'return-self-cgu32'})
        for variant in ['return-self-cgu8', 'return-self-cgu32']:
            self.assertEqual(sorted(r['length'] for r in builds[variant]), [255,300,316])
        self.assertEqual([r['length'] for r in builds['return-self-cgu1']], [614])

    def test_return_signature_does_not_change_writer_instructions(self):
        a, b = [self.report['builds'][k][-1] for k in ['unit', 'return-self']]
        fields = {i for r in a['references'] for i in range(r['offset'], r['offset']+4)}
        self.assertEqual([r['offset'] for r in a['references']], [r['offset'] for r in b['references']])
        x, y = bytes.fromhex(a['hex']), bytes.fromhex(b['hex'])
        self.assertEqual(bytes(v for i,v in enumerate(x) if i not in fields), bytes(v for i,v in enumerate(y) if i not in fields))
        self.assertNotEqual(len(x), self.report['targets'][2]['length'])

    def test_reference_corruption_rejected(self):
        report = copy.deepcopy(self.report)
        report['builds']['unit'][0]['references'][0]['operand_destination'] ^= 1
        with self.assertRaises(ValueError):
            v.verify(report)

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
        report['builds']['return-self'][0]['credited'] = True
        with self.assertRaises(ValueError):
            v.verify(report)
