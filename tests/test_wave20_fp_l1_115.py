"""RE-004 Wave-20 fp-l1 census: node #115 first-party l1 complete-FDE byte matches."""
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-node115-wave20-fp-l1-census'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def load_census():
    spec = importlib.util.spec_from_file_location('w20_fp_l1_census', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Wave20FpL1Census(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.census = load_census()
        cls.doc = json.loads((PACKET / 'windows.json').read_text(encoding='utf-8'))
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()

    def test_verifier_passes(self):
        n, total, raw = self.census.verify(quiet=True)
        self.assertEqual(n, self.doc['summary']['windows'])
        self.assertEqual(total, self.doc['summary']['bytes'])
        self.assertEqual(raw, self.doc['summary']['raw_equal_bytes'])
        self.assertGreaterEqual(n, 1)

    def test_digest_and_prefix(self):
        self.assertEqual(self.doc['target']['sha256'], DIGEST)
        self.assertEqual(self.census.TARGET_SHA256, DIGEST)
        for w in self.doc['windows']:
            self.assertTrue(w['id'].startswith('node115-w20-fp-l1-'))
            self.assertEqual(w['target'], 'node115')
            if 'dependency' in w:
                self.assertIn(w['dependency'], ('rust-core', 'rust-alloc', 'rust-std'))
                self.assertEqual(w['source_kind'], 'sysroot-crate rebuild')
            else:
                self.assertEqual(w['source_kind'], 'first-party rebuild')
        fp = [w for w in self.doc['windows'] if 'dependency' not in w]
        self.assertGreaterEqual(len(fp), 1)

    def test_no_overlap_with_registry_or_self(self):
        reg = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding='utf-8'))['windows']
        # Pre-Wave-20 baseline; cross-packet overlap is owned by RE-001-node115-wave20-consolidation.
        occ = sorted((w['start'], w['end']) for w in reg if w.get('target') == 'node115'
                     and not w['id'].startswith('node115-w20-'))
        import bisect
        prev = -1
        for w in self.doc['windows']:
            s, e = w['start'], w['end']
            self.assertGreaterEqual(s, prev)
            prev = e
            i = bisect.bisect_right(occ, (s, float('inf')))
            self.assertFalse(i > 0 and occ[i - 1][1] > s, w['id'])
            self.assertFalse(i < len(occ) and occ[i][0] < e, w['id'])

    def test_corrupted_body_fails(self):
        w = self.doc['windows'][0]
        rels = self.doc['relocations'][0]
        masked = {k for r in rels for k in range(r['offset'], r['offset'] + 4)}
        off = next(k for k in range(w['end'] - w['start']) if k not in masked)
        bad = bytearray(self.bodies)
        bad[w['source']['offset'] + off] ^= 0xff
        doc = json.loads(json.dumps(self.doc))
        doc['summary']['bodies_bin_sha256'] = self.census.sha(bytes(bad))
        for x in doc['windows']:
            if x['source']['offset'] == w['source']['offset']:
                x['source']['body_sha256'] = self.census.sha(
                    bytes(bad[x['source']['offset']:x['source']['offset'] + x['end'] - x['start']]))
        with self.assertRaises(ValueError):
            self.census.verify(doc=doc, bodies=bytes(bad), quiet=True)

    def test_shifted_window_fails(self):
        doc = json.loads(json.dumps(self.doc))
        doc['windows'][0]['start'] += 1
        with self.assertRaises(ValueError):
            self.census.verify(doc=doc, bodies=self.bodies, quiet=True)


if __name__ == '__main__':
    unittest.main()
