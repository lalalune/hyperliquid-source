"""RE-005 #3912. Validate actual compiler comparisons separately from placement diagnostics."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT/'research/work-items/RE-005-i3912-action-compiler-windows'
spec = importlib.util.spec_from_file_location('compiler_windows', HERE/'verify.py')
proof = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proof)


class CompilerWindows(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = proof.model.load_image(proof.NODE, proof.SHA)
        cls.windows = proof.load_registry(ROOT)['windows']
        cls.rows = list(proof.pairs(cls.windows))
        cls.report = proof.analyze(cls.image, cls.windows)

    def test_unplaced_only(self):
        self.assertEqual(self.report, json.loads((HERE/'comparison.json').read_bytes()))
        summary = self.report['active']['all']
        self.assertEqual(summary['windows'], 343)
        self.assertEqual(summary['relocation_qualified_windows'], 343)
        self.assertEqual(summary['raw_equal_windows'], 0)
        self.assertEqual(summary['bytes'], 310730)
        self.assertEqual(summary['raw_equal_bytes'], 270477)
        self.assertEqual(summary['relocation_bytes'], 42208)
        self.assertEqual(summary['equal_non_relocation_bytes'], 268522)
        self.assertEqual(self.report['diagnostic_only']['all']['raw_equal_windows'], 59)

    def test_reject_prediction_as_compiler_bytes(self):
        for row, prior in self.rows:
            self.assertNotIn('/placed.', row['source']['path'])
            altered = dict(row, source=prior['source'])
            with self.assertRaisesRegex(ValueError, 'compiler source changed|linked MultiSig source'):
                proof.compare_one(self.image, altered, prior)
            with self.assertRaisesRegex(ValueError, 'extent'):
                proof.compare_one(self.image, dict(row, end=row['end']-1), prior)

    def test_corruption_outside_fields(self):
        for row, prior in self.rows:
            a, end = row['start'], row['end']
            p = self.image.offset(a)
            target = self.image.blob[p:p+end-a]
            body = bytearray(proof.source(row))
            fields = proof.fields(row)
            mask = {f['offset']+i for f in fields for i in range(4)}
            at = next(i for i in range(len(body)) if i not in mask)
            body[at] ^= 1
            self.assertFalse(proof.compare(body, target, fields)['relocation_qualified'])

    def test_reuse_failures_remain_excluded(self):
        old = json.loads((HERE/'historical.json').read_bytes())
        for w in old:
            if w['start'] in proof.WITHDRAWN:
                for candidate in (w, dict(w, source={'path': 'research/work-items/RE-010-alt-action-serializers/bodies.bin'})):
                    with self.assertRaisesRegex(ValueError, 'withdrawn copy'):
                        list(proof.pairs([*self.windows, candidate]))

    def test_trial_is_compiler_output(self):
        (row, prior), = [(w, p) for w, p in self.rows if w['start'] == 0x36ab130]
        packet = HERE.with_name('RE-005-i3912-action-payload-data')
        trial = json.loads((packet/'trial.json').read_bytes())
        self.assertEqual(proof.source(row), bytes.fromhex(trial['body']))
        self.assertEqual(proof.fields(row), trial['relocations'])
        self.assertEqual(proof.compare_one(self.image, row, prior)[1]['raw_equal_bytes'], 764)


if __name__ == '__main__':
    unittest.main()
