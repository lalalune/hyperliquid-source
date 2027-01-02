"""Wave-20 `rmp-serde-c` bucket census (RE-005) for node #115.

Runs the packet verifier and checks counts, digest, window prefix, schema,
no overlap with research/byte-windows.json and a corruption control.
"""
import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-wave20-rmp-serde-c-census'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PREFIX = 'node115-w20-rmp-serde-c-'


def load_census():
    spec = importlib.util.spec_from_file_location('w20c_census', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Wave20RmpSerdeC115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.census = load_census()
        cls.doc = json.loads((PACKET / 'windows.json').read_text(encoding='utf-8'))
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()

    def test_target_digest(self):
        data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), TARGET_SHA256)
        self.assertEqual(self.doc['target_sha256'], TARGET_SHA256)

    def test_verifier_passes_and_counts(self):
        n, total, raw = self.census.verify(quiet=True)
        s = self.doc['summary']
        self.assertEqual(n, s['windows'])
        self.assertEqual(total, s['bytes'])
        self.assertEqual(raw, s['raw_equal_bytes'])
        self.assertGreater(n, 0)
        self.assertEqual(n, len(self.doc['windows']))
        self.assertEqual(sum(w['end'] - w['start'] for w in self.doc['windows']), total)

    def test_prefix_schema_and_attribution(self):
        keys = ['id', 'label', 'component', 'dependency', 'target', 'start', 'end', 'target_body_sha256',
                'source', 'source_kind', 'boundary_basis', 'evidence', 'relocations']
        existing = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding='utf-8'))['windows']
        sample = next(w for w in existing if w.get('dependency') == 'vendored-crates')
        self.assertEqual(set(keys), set(sample))
        for w in self.doc['windows']:
            self.assertEqual(list(w), keys)
            self.assertTrue(w['id'].startswith(PREFIX))
            self.assertEqual(w['dependency'], 'vendored-crates')
            self.assertEqual(w['component'], 'foundation')
            self.assertIsInstance(w['start'], int)
            self.assertIsInstance(w['end'], int)

    def test_no_overlap_with_registered_windows(self):
        existing = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding='utf-8'))['windows']
        occ = sorted((w['start'], w['end']) for w in existing
                     if w.get('target') == 'node115' and not w['id'].startswith('node115-w20-'))
        ids = {w['id'] for w in existing if not w['id'].startswith('node115-w20-')}
        import bisect
        for w in self.doc['windows']:
            self.assertNotIn(w['id'], ids)
            i = bisect.bisect_right(occ, (w['start'], float('inf')))
            if i > 0:
                self.assertLessEqual(occ[i - 1][1], w['start'], w['id'])
            if i < len(occ):
                self.assertGreaterEqual(occ[i][0], w['end'], w['id'])
        spans = sorted((w['start'], w['end']) for w in self.doc['windows'])
        for a, b in zip(spans, spans[1:]):
            self.assertLessEqual(a[1], b[0])

    def test_corruption_control(self):
        w = self.doc['windows'][0]
        rec = self.doc['records'][0]
        masked = {k for r in rec['relocations'] for k in range(r['offset'], r['offset'] + 4)}
        flip = next(i for i in range(w['end'] - w['start']) if i not in masked)
        bad = bytearray(self.bodies)
        bad[w['source']['offset'] + flip] ^= 0xFF
        with tempfile.TemporaryDirectory() as td:
            bpath = Path(td) / 'bodies.bin'
            bpath.write_bytes(bytes(bad))
            doc = json.loads(json.dumps(self.doc))
            doc['summary']['bodies_bin_sha256'] = hashlib.sha256(bytes(bad)).hexdigest()
            for x in doc['windows']:
                if x['source']['offset'] == w['source']['offset']:
                    x['source']['body_sha256'] = hashlib.sha256(
                        bytes(bad[x['source']['offset']:x['source']['offset'] + x['end'] - x['start']])).hexdigest()
            for x, r in zip(doc['windows'], doc['records']):
                r['source_body_sha256'] = x['source']['body_sha256']
            wpath = Path(td) / 'windows.json'
            wpath.write_text(json.dumps(doc), encoding='utf-8')
            with self.assertRaises(SystemExit):
                self.census.verify(windows_path=wpath, bodies_path=bpath, quiet=True)

    def test_target_shift_control(self):
        # A window shifted by one byte must not be a complete FDE / must fail compare.
        doc = json.loads(json.dumps(self.doc))
        doc['windows'][0]['start'] += 1
        with tempfile.TemporaryDirectory() as td:
            wpath = Path(td) / 'windows.json'
            wpath.write_text(json.dumps(doc), encoding='utf-8')
            with self.assertRaises(SystemExit):
                self.census.verify(windows_path=wpath, quiet=True)


if __name__ == '__main__':
    unittest.main()
