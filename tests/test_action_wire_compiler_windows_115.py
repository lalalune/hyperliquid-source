"""RE-005 #3912. Validate actual compiler comparisons separately from placement diagnostics."""
import importlib.util
import json
import struct
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import unfilled  # noqa: E402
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

    def test_repaired_pointers_preserve_the_original_snapshot(self):
        original = proof.historical_windows()
        repaired = json.loads((HERE/'historical.json').read_bytes())
        rows = proof.document(proof.SERIALIZERS)['records']
        changed = 0
        for a, b in zip(original, repaired, strict=True):
            while a:
                if a['evidence'] == proof.SERIALIZERS:
                    i = b['relocations']['pointer'][1]
                    self.assertEqual(rows[i]['start'], a['start'])
                    changed += a['relocations']['pointer'][1] != i
                    a['relocations']['pointer'][1] = i
                a, b = a.get('prior_candidate'), b.get('prior_candidate')
        self.assertEqual(changed, 257)
        self.assertEqual(original, repaired)

    def test_reject_retargeted_and_modified_history(self):
        archive = HERE/'historical.json'
        read = Path.read_bytes
        windows = json.loads(read(archive))
        row = next(w['prior_candidate'] for w in windows
                   if w['prior_candidate']['evidence'] == proof.SERIALIZERS)
        pointer = row['relocations']['pointer']
        with patch.object(Path, 'read_bytes', lambda p: json.dumps(windows, sort_keys=True).encode()
                          if p == archive else read(p)):
            pointer[1] += 1
            with self.assertRaisesRegex(ValueError, 'repaired serializer pointer'):
                proof.historical_windows()
            pointer[1] -= 1
            row['id'] += '-mutated'
            with self.assertRaisesRegex(ValueError, 'original compiler windows'):
                proof.historical_windows()

    def test_live_serializer_pointers_identify_the_same_records(self):
        indices = proof.serializer_indices()
        self.assertEqual(len(indices), 330)
        self.assertEqual(sum(old != new for old, new in indices.values()), 254)
        for row, prior in self.rows:
            if row['start'] not in indices:
                continue
            old, new = indices[row['start']]
            wrong = old if old != new else new + 1
            ref = dict(path=proof.SERIALIZERS, pointer=['records', wrong, 'relocations'])
            with self.assertRaisesRegex(ValueError, 'serializer pointer'):
                proof.compare_one(self.image, dict(row, relocations=ref), prior)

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
        old = proof.historical_windows()
        for w in old:
            if w['start'] in proof.WITHDRAWN:
                for candidate in (w, dict(w, source={'path': 'research/work-items/RE-010-alt-action-serializers/bodies.bin'})):
                    with self.assertRaisesRegex(ValueError, 'withdrawn copy'):
                        list(proof.pairs([*self.windows, candidate]))

    def test_dispatcher_copy_call_targets(self):
        # The separate RE-001 differing-copy catalogue can reuse these bytes.
        # Check the reason each original Action registration remains excluded.
        expected = {0x2bd0ef0: (0x2bc95f0, 83), 0x4d81e00: (0x36aef70, 50),
                    0x4d89700: (0x36aef70, 86)}
        self.assertEqual(set(expected), proof.WITHDRAWN)
        active = {w['start']: w for w in self.windows if w['target'] == 'node115'}
        evidence = 'research/work-items/RE-001-node115-exact-copy-registration/differing.json'
        copies = proof.document(evidence)['records']

        def callee(start, offset):
            pc = start + offset
            pos = self.image.offset(pc)
            self.assertEqual(self.image.blob[pos-1], 0xe8)
            target = pc + 4 + struct.unpack_from('<i', self.image.blob, pos)[0]
            return target, self.image.exact_fde(target)[1] - target

        for start, (base, count) in expected.items():
            offsets = [f['offset'] for f in proof.fields(unfilled(active[base])) if f['kind'] == 4]
            self.assertEqual(len(offsets), 92)
            pairs = [(off, callee(base, off), callee(start, off)) for off in offsets]
            different = [[off, a, b] for off, (a, left), (b, right) in pairs if left != right]
            self.assertEqual(len(different), count)
            w = active.get(start)
            w = w and unfilled(w)
            if w and w['id'] == f'node115-dcopy-{start:x}':
                self.assertEqual(w['evidence'], evidence)
                row, = [r for r in copies if r['start'] == start]
                self.assertEqual(row['twin_start'], base)
                for site in different:
                    self.assertIn(site, row['differing_fields'])

    def test_trial_is_compiler_output(self):
        (row, prior), = [(w, p) for w, p in self.rows if w['start'] == 0x36ab130]
        packet = HERE.with_name('RE-005-i3912-action-payload-data')
        trial = json.loads((packet/'trial.json').read_bytes())
        self.assertEqual(proof.source(row), bytes.fromhex(trial['body']))
        self.assertEqual(proof.fields(row), trial['relocations'])
        self.assertEqual(proof.compare_one(self.image, row, prior)[1]['raw_equal_bytes'], 764)


if __name__ == '__main__':
    unittest.main()
