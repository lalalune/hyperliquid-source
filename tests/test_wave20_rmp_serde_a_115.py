"""Tests for RE-005-node115-wave20-rmp-serde-a-census (node #115 rmp-serde-a bucket)."""
import copy
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-wave20-rmp-serde-a-census'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PREFIX = 'node115-w20-rmp-serde-a-'

sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402


def load_census():
    spec = importlib.util.spec_from_file_location('w20_rsa_census', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestWave20RmpSerdeA115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_census()
        cls.doc = json.loads((PACKET / 'windows.json').read_text())
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()
        cls.target = (ROOT / 'artifacts/node/115/hl-node').read_bytes()

    def test_target_digest(self):
        self.assertEqual(hashlib.sha256(self.target).hexdigest(), TARGET_SHA256)
        self.assertEqual(self.doc['target_binary']['sha256'], TARGET_SHA256)

    def test_verifier_end_to_end(self):
        total, raw = self.mod.verify(rebuild=False)
        s = self.doc['summary']
        self.assertEqual(s['windows'], len(self.doc['windows']))
        self.assertGreater(s['windows'], 0)
        self.assertEqual(total, s['bytes'])
        self.assertEqual(raw, s['raw_equal_bytes'])

    def test_counts_prefix_and_attribution(self):
        ws = self.doc['windows']
        self.assertEqual(len(ws), len(self.doc['records']))
        self.assertEqual(len({w['id'] for w in ws}), len(ws))
        for w in ws:
            self.assertTrue(w['id'].startswith(PREFIX))
            self.assertEqual(w['target'], 'node115')
            self.assertEqual(w['component'], 'foundation')
            self.assertEqual(w['dependency'], 'vendored-crates')
            self.assertEqual(w['source_kind'], 'published-crate rebuild')
        for r in self.doc['records']:
            self.assertNotIn('hl_w20_rsa', r['source_symbol'])
            self.assertNotIn('drop_in_place', r['source_symbol'])

    def test_no_overlap_with_registry_or_each_other(self):
        reg = json.loads((ROOT / 'research/byte-windows.json').read_text())['windows']
        iv = sorted((w['start'], w['end']) for w in reg if w.get('target') == 'node115'
                    and not w['id'].startswith(PREFIX))
        import bisect
        prev = -1
        for w in self.doc['windows']:
            s, e = w['start'], w['end']
            self.assertGreaterEqual(s, prev)
            prev = e
            i = bisect.bisect_right(iv, (s, float('inf')))
            self.assertFalse(i > 0 and iv[i - 1][1] > s, w['id'])
            self.assertFalse(i < len(iv) and iv[i][0] < e, w['id'])

    def test_registry_shape_and_pointer_resolution(self):
        keys = set(self.mod.WINDOW_KEYS)
        for i, w in enumerate(self.doc['windows']):
            self.assertEqual(set(w), keys)
            ref = w['relocations']
            value = self.doc
            for k in ref['pointer']:
                value = value[k]
            self.assertIs(value, self.doc['records'][i]['relocations'])

    def test_corruption_controls(self):
        w = max(self.doc['windows'], key=lambda x: x['end'] - x['start'])
        r = self.doc['records'][self.doc['windows'].index(w)]
        body = self.bodies[w['source']['offset']:w['source']['offset'] + w['end'] - w['start']]
        data, text, _, _ = self.mod.load_target()
        tgt = self.mod.target_body(data, text, w['start'], w['end'])
        self.assertTrue(byte_progress.compare(body, tgt, r['relocations'])['relocation_qualified'])
        masked = {o for x in r['relocations'] for o in range(x['offset'], x['offset'] + x['width'])}
        flip = next(i for i in range(len(body)) if i not in masked)
        bad = bytearray(body)
        bad[flip] ^= 0xff
        self.assertFalse(byte_progress.compare(bytes(bad), tgt, r['relocations'])['relocation_qualified'])
        # Shifted target extent must also fail.
        shifted = self.mod.target_body(data, text, w['start'] + 1, w['end'] + 1)
        self.assertFalse(byte_progress.compare(body, shifted, r['relocations'])['relocation_qualified'])
        # Corrupted bodies.bin must be rejected by the verifier.
        bad_bodies = bytearray(self.bodies)
        bad_bodies[w['source']['offset'] + flip] ^= 0xff
        with self.assertRaises(SystemExit):
            self.mod.verify(rebuild=False, bodies=bytes(bad_bodies))
        # A tampered window extent must be rejected.
        doc = copy.deepcopy(self.doc)
        doc['windows'][0]['end'] += 1
        with self.assertRaises(SystemExit):
            self.mod.verify(rebuild=False, doc=doc)

    def test_manifest(self):
        lines = (PACKET / 'MANIFEST.sha256').read_text().splitlines()
        self.assertEqual({line.split(None, 1)[1].lstrip("*") for line in lines if line.strip()}, {'bodies.bin', 'census.py', 'families.json', 'harness/bin_a/Cargo.toml', 'harness/bin_a/src/main.rs', 'harness/bin_ps2/Cargo.toml', 'harness/bin_ps2/src/combos.rs', 'harness/bin_ps2/src/main.rs', 'harness/bin_ps/Cargo.toml', 'harness/bin_ps/src/bulk.rs', 'harness/bin_ps/src/combos.rs', 'harness/bin_ps/src/main.rs', 'harness/bin_ps/src/pairstore.rs', 'harness/bin_vec/Cargo.toml', 'harness/bin_vec/src/bulk.rs', 'harness/bin_vec/src/main.rs', 'harness/bin_vec/src/unk.rs', 'harness/bin_vec/src/vecs.rs', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/lib_a/Cargo.toml', 'harness/lib_a/src/lib.rs', 'licenses.json', 'README.md', 'windows.json'})
        for line in lines:
            digest, rel = line.split(None, 1)
            rel = rel.lstrip('*')
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_harness_forbids_unsafe(self):
        for p in (PACKET / 'harness').rglob('*.rs'):
            src = p.read_text()
            self.assertNotIn('unsafe {', src, p)
        for rel in ('bin_a/src/main.rs', 'bin_ps/src/main.rs', 'bin_vec/src/main.rs', 'bin_ps2/src/main.rs',
                    'lib_a/src/lib.rs'):
            self.assertIn('#![forbid(unsafe_code)]', (PACKET / 'harness' / rel).read_text(), rel)


if __name__ == '__main__':
    unittest.main()
