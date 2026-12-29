"""Tests for RE-005-node115-wave20-serde-json-b-census (node #115 serde_json generic windows)."""
import bisect
import copy
import hashlib
import importlib.util
import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-wave20-serde-json-b-census'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PREFIX = 'node115-w20-serde-json-b-'
EXPECTED = {'windows': 1278, 'bytes': 283208, 'raw_equal_bytes': 254255, 'relocation_bytes': 31736,
            'unique_bodies': 160, 'bucket_windows': 451, 'bucket_bytes': 138377}
BODIES_SHA256 = '5d6ee26e1680d616f9b84373b1e68d5e0b8159f8ccd1a3651ae61b335d58b5d0'

sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402


def load_census():
    sys.dont_write_bytecode = True  # keep the packet free of __pycache__
    spec = importlib.util.spec_from_file_location('w20_sjb_census', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestWave20SerdeJsonB115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_census()
        cls.doc = json.loads((PACKET / 'windows.json').read_text())
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()
        cls.target = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        cls.registry = json.loads((ROOT / 'research/byte-windows.json').read_text())

    def test_target_digest(self):
        self.assertEqual(hashlib.sha256(self.target).hexdigest(), TARGET_SHA256)
        self.assertEqual(self.doc['target_binary']['sha256'], TARGET_SHA256)

    def test_verifier_end_to_end(self):
        sm = self.mod.verify(False)
        self.assertEqual(sm, self.doc['summary'])
        self.assertGreater(sm['windows'], 0)
        self.assertEqual(sm['windows'], len(self.doc['windows']))
        self.assertEqual(sm['bytes'], sum(w['end'] - w['start'] for w in self.doc['windows']))
        self.assertEqual(sm['normalized_windows'], 0)
        self.assertEqual(len(self.doc['window_details']), len(self.doc['windows']))

    def test_exact_counts_and_digests(self):
        sm = self.doc['summary']
        for k, v in EXPECTED.items():
            self.assertEqual(sm[k], v, k)
        self.assertEqual(len(self.doc['windows']), EXPECTED['windows'])
        self.assertEqual(hashlib.sha256(self.bodies).hexdigest(), BODIES_SHA256)
        self.assertEqual(self.doc['bodies_bin_sha256'], BODIES_SHA256)
        self.assertEqual(len({w['id'] for w in self.doc['windows']}), EXPECTED['windows'])

    def test_harness_source_is_generated_by_gen_py(self):
        # gen.rs must be exactly what the packaged gen.py emits (the generator that built bodies.bin).
        import tempfile
        spec = importlib.util.spec_from_file_location('w20_sjb_gen', PACKET / 'harness/gen.py')
        gen = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gen)
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / 'bin_sjb/src').mkdir(parents=True)
            gen.HERE = Path(td)
            gen.Gen().run()
            out = (Path(td) / 'bin_sjb/src/gen.rs').read_bytes()
        self.assertEqual(out, (PACKET / 'harness/bin_sjb/src/gen.rs').read_bytes())

    def test_schema_prefix_and_attribution(self):
        ref = next(w for w in self.registry['windows'] if w.get('dependency') == 'vendored-crates')
        for w in self.doc['windows']:
            self.assertEqual(set(w), set(ref), w['id'])
            self.assertTrue(w['id'].startswith(PREFIX))
            self.assertEqual((w['target'], w['component'], w['dependency']), ('node115', 'foundation', 'vendored-crates'))
            self.assertIs(type(w['start']), int)
            self.assertIs(type(w['end']), int)
            ptr = w['relocations']['pointer']
            rels = self.doc[ptr[0]][ptr[1]]
            self.assertIsInstance(rels, list)
        for d in self.doc['window_details']:
            self.assertIn(d['crate'], ('serde_json', 'serde_core'))
            self.assertNotIn('drop_in_place', d['source_symbol'])
            self.assertIsNotNone(self.mod.owner_crate(d['source_symbol']))

    def test_no_overlap_with_registry_or_self(self):
        # Pre-Wave-20 baseline; cross-packet overlap is owned by RE-001-node115-wave20-consolidation.
        iv = sorted((w['start'], w['end']) for w in self.registry['windows'] if w['target'] == 'node115'
                    and not w['id'].startswith('node115-w20-'))
        starts = [s for s, _ in iv]
        mine = sorted((w['start'], w['end']) for w in self.doc['windows'])
        for s, e in mine:
            i = bisect.bisect_right(starts, s) - 1
            self.assertFalse(i >= 0 and iv[i][1] > s, hex(s))
            self.assertFalse(i + 1 < len(iv) and iv[i + 1][0] < e, hex(s))
        for (_, e0), (s1, _) in zip(mine, mine[1:]):
            self.assertLessEqual(e0, s1)

    def test_complete_fde_extents(self):
        tsv = ROOT / 'work/index/node-115-fde.tsv'
        if not tsv.is_file():
            self.skipTest('work/index/node-115-fde.tsv not generated (make index)')
        fdes = {}
        for line in tsv.read_text().splitlines()[1:]:
            c = line.split('\t')
            if c[3] == '.text':
                fdes[int(c[0], 16)] = int(c[1], 16)
        for w in self.doc['windows']:
            self.assertEqual(fdes.get(w['start']), w['end'], w['id'])

    def test_corruption_controls(self):
        data, text, _, _ = self.mod.load_target()
        t_va, t_off = text['address'], text['offset']
        w = self.doc['windows'][0]
        s, e = w['start'], w['end']
        body = self.bodies[w['source']['offset']:w['source']['offset'] + e - s]
        ptr = w['relocations']['pointer']
        rels = self.doc[ptr[0]][ptr[1]]
        tgt = data[t_off + s - t_va:t_off + e - t_va]
        self.assertTrue(byte_progress.compare(body, tgt, rels)['relocation_qualified'])
        masked = {k for r in rels for k in range(r['offset'], r['offset'] + 4)}
        i = next(k for k in range(len(body)) if k not in masked)
        bad = bytearray(body)
        bad[i] ^= 0xff
        self.assertFalse(byte_progress.compare(bytes(bad), tgt, rels)['relocation_qualified'])
        badt = bytearray(tgt)
        badt[i] ^= 0x01
        self.assertFalse(byte_progress.compare(body, bytes(badt), rels)['relocation_qualified'])
        # Without the relocation mask the window is not raw-equal unless it truly is.
        res = byte_progress.compare(body, tgt, [])
        self.assertEqual(res['raw_equal'], body == tgt)
        # The packet verifier rejects a corrupted bodies.bin and a shifted window.
        corrupt = bytearray(self.bodies)
        corrupt[w['source']['offset'] + i] ^= 0xff
        with self.assertRaises(SystemExit):
            self.mod.verify(False, doc=self.doc, bodies=bytes(corrupt))
        shifted = copy.deepcopy(self.doc)
        shifted['windows'][0]['end'] -= 1
        with self.assertRaises(SystemExit):
            self.mod.verify(False, doc=shifted, bodies=self.bodies)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-node115-wave20-serde-json-b-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_sjb/Cargo.toml', 'harness/bin_sjb/src/gen.rs', 'harness/bin_sjb/src/main.rs', 'harness/gen.py', 'licenses.json', 'windows.json'])
        lines = (PACKET / 'MANIFEST.sha256').read_text().splitlines()
        self.assertGreaterEqual(len(lines), 8)
        names = set()
        for line in lines:
            digest, rel = line.split(None, 1)
            rel = rel.lstrip('*')
            names.add(rel)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        for required in ('windows.json', 'bodies.bin', 'census.py', 'README.md', 'licenses.json',
                         'harness/Cargo.toml', 'harness/Cargo.lock', 'harness/gen.py',
                         'harness/bin_sjb/Cargo.toml', 'harness/bin_sjb/src/main.rs',
                         'harness/bin_sjb/src/gen.rs'):
            self.assertIn(required, names)

    def test_harness_is_safe_and_neutral(self):
        for rel in ('harness/bin_sjb/src/main.rs',):
            src = (PACKET / rel).read_text()
            self.assertIn('#![forbid(unsafe_code)]', src)
        gen = (PACKET / 'harness/bin_sjb/src/gen.rs').read_text()
        self.assertNotIn('unsafe', gen)
        lic = json.loads((PACKET / 'licenses.json').read_text())
        self.assertIn('serde_json 1.0.154', lic)
        lock = (PACKET / 'harness/Cargo.lock').read_text()
        for key in lic:
            name, ver = key.split(' ', 1)
            self.assertIn(f'name = "{name}"\nversion = "{ver}"', lock, key)
        for p in PACKET.rglob('*'):
            self.assertNotEqual(p.name, '__pycache__')
            if p.is_file() and p.suffix in ('.py', '.rs', '.toml', '.json', '.md', '.lock', '.sha256'):
                # Only the target's own build root (/home/ubuntu/hl/, used by the Location gate) may appear.
                self.assertIsNone(re.search(r'/home/(?!ubuntu/hl/)|/Users/', p.read_text(errors='replace')), str(p))


if __name__ == '__main__':
    unittest.main()
