"""RE-005 Wave-20 bucket serde-json-a: node #115 serde_json/serde_core monomorph census checks."""
import bisect
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-wave20-serde-json-a-census'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PREFIX = 'node115-w20-serde-json-a-'


def load_census():
    spec = importlib.util.spec_from_file_location('w20_sja_census', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Wave20SerdeJsonA115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.census = load_census()
        cls.doc = json.loads((PACKET / 'windows.json').read_text())
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()
        cls.target = (ROOT / 'artifacts/node/115/hl-node').read_bytes()

    def test_target_digest(self):
        self.assertEqual(hashlib.sha256(self.target).hexdigest(), TARGET_SHA256)
        self.assertEqual(self.doc['target_binary']['sha256'], TARGET_SHA256)

    def test_verifier_passes(self):
        doc = self.census.verify(quiet=True)
        self.assertEqual(doc['summary']['windows'], len(doc['windows']))

    def test_counts_and_prefix(self):
        ws = self.doc['windows']
        self.assertGreater(len(ws), 0)
        self.assertEqual(len(ws), self.doc['summary']['windows'])
        self.assertEqual(sum(w['end'] - w['start'] for w in ws), self.doc['summary']['bytes'])
        self.assertEqual(len({w['id'] for w in ws}), len(ws))
        for w in ws:
            self.assertTrue(w['id'].startswith(PREFIX))
            self.assertEqual(w['target'], 'node115')
            self.assertEqual(w['dependency'], 'vendored-crates')
            self.assertEqual(list(w.keys()), self.census.WINDOW_KEYS)
        self.assertEqual(hashlib.sha256(self.bodies).hexdigest(), self.doc['bodies_sha256'])

    def test_no_overlap_with_registry_or_self(self):
        reg = json.loads((ROOT / 'research/byte-windows.json').read_text())['windows']
        iv = sorted((w['start'], w['end']) for w in reg
                    if w.get('target') == 'node115' and not w['id'].startswith(PREFIX))
        prev = -1
        for w in sorted(self.doc['windows'], key=lambda w: w['start']):
            s, e = w['start'], w['end']
            self.assertGreaterEqual(s, prev)
            prev = e
            i = bisect.bisect_right(iv, (s, float('inf')))
            self.assertFalse(i > 0 and iv[i - 1][1] > s, w['id'])
            self.assertFalse(i < len(iv) and iv[i][0] < e, w['id'])

    def test_corruption_control(self):
        from byte_progress import compare  # census put tools/ on sys.path
        text = next(s for s in self.census.sections(self.target) if s['name'] == '.text')
        for w, r in list(zip(self.doc['windows'], self.doc['records']))[:25]:
            body = bytearray(self.bodies[w['source']['offset']:w['source']['offset'] + w['end'] - w['start']])
            tgt = self.target[text['offset'] + w['start'] - text['address']:text['offset'] + w['end'] - text['address']]
            self.assertTrue(compare(bytes(body), tgt, r['relocations'])['relocation_qualified'])
            masked = {x['offset'] + k for x in r['relocations'] for k in range(4)}
            pos = max(k for k in range(len(body)) if k not in masked)
            body[pos] ^= 0x5a
            self.assertFalse(compare(bytes(body), tgt, r['relocations'])['relocation_qualified'], w['id'])
            # Dropping the relocation records must also fail unless the window is raw-equal.
            if r['raw_equal_bytes'] != w['end'] - w['start']:
                good = self.bodies[w['source']['offset']:w['source']['offset'] + w['end'] - w['start']]
                self.assertFalse(compare(good, tgt, [])['relocation_qualified'], w['id'])


if __name__ == '__main__':
    unittest.main()
