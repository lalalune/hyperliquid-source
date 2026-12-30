"""Tests for RE-002-node115-wave20-sysroot-mono-census (node #115 only)."""
import bisect
import copy
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REL = 'research/work-items/RE-002-node115-wave20-sysroot-mono-census'
PACKET = ROOT / REL
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PREFIX = 'node115-w20-sysroot-mono-'
WINDOW_KEYS = {'id', 'label', 'component', 'dependency', 'target', 'start', 'end', 'target_body_sha256',
               'source', 'source_kind', 'boundary_basis', 'evidence', 'relocations'}
# Finalized packet state (README.md); any change to the window set must update these.
EXPECTED_WINDOWS = 1294
EXPECTED_BYTES = 656225
EXPECTED_RAW_EQUAL = 629686
EXPECTED_BODIES_SHA256 = '3d8ce55d4dff59d7ce2bd0da39d00af21a992f440c7f1b8db0d5d0f04185b1c0'

sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402


def load_census():
    sys.dont_write_bytecode = True  # keep the evidence packet free of __pycache__
    spec = importlib.util.spec_from_file_location('w20_sysroot_mono_census', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestWave20SysrootMono115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_census()
        cls.doc = json.loads((PACKET / 'windows.json').read_text())
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()
        cls.target = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        cls.text = next(x for x in cls.mod.sections(cls.target) if x['name'] == '.text')

    def tgt(self, s, e):
        t = self.text
        return self.target[t['offset'] + s - t['address']:t['offset'] + e - t['address']]

    def test_target_digest(self):
        self.assertEqual(hashlib.sha256(self.target).hexdigest(), TARGET_SHA256)
        self.assertEqual(self.doc['target_binary']['sha256'], TARGET_SHA256)

    def test_verifier_passes_and_counts(self):
        n, total, raw = self.mod.verify(rebuild=False)
        s = self.doc['summary']
        self.assertEqual((n, total, raw), (EXPECTED_WINDOWS, EXPECTED_BYTES, EXPECTED_RAW_EQUAL))
        self.assertEqual((s['windows'], s['bytes'], s['raw_equal_bytes']), (n, total, raw))
        self.assertEqual(s['bodies_bin_sha256'], EXPECTED_BODIES_SHA256)
        self.assertEqual(hashlib.sha256(self.bodies).hexdigest(), EXPECTED_BODIES_SHA256)
        self.assertEqual(sum(v['windows'] for v in s['by_dependency'].values()), n)
        self.assertEqual(sum(v['bytes'] for v in s['by_dependency'].values()), total)
        self.assertEqual(sum(v['windows'] for v in s['by_family'].values()), n)
        self.assertEqual(sum(s['by_build'].values()), n)
        self.assertEqual(s['dropped_not_reproduced_by_current_harness'], {'windows': 0, 'bytes': 0})

    def test_window_entries_have_registry_shape(self):
        for i, w in enumerate(self.doc['windows']):
            self.assertEqual(set(w), WINDOW_KEYS)
            self.assertTrue(w['id'].startswith(PREFIX))
            self.assertEqual(w['id'], f'{PREFIX}{w["start"]:x}')
            self.assertEqual(w['target'], 'node115')
            self.assertEqual(w['component'], 'foundation')
            self.assertIn(w['dependency'], ('rust-alloc', 'rust-core', 'rust-std'))
            self.assertEqual(w['source']['path'], f'{REL}/bodies.bin')
            self.assertEqual(w['relocations'], {'path': f'{REL}/windows.json', 'pointer': ['records', i, 'relocations']})
            value = self.doc
            for k in w['relocations']['pointer']:
                value = value[k]
            self.assertIs(value, self.doc['records'][i]['relocations'])
            self.assertNotIn('hl_w20_sm', w['label'])

    def test_fde_extents(self):
        tsv = self.mod.tsv_fdes()
        for w in self.doc['windows']:
            self.assertEqual(tsv.get(w['start']), w['end'], w['id'])

    def test_no_overlap_with_registry_or_self(self):
        reg = json.loads((ROOT / 'research/byte-windows.json').read_text())['windows']
        ivs = sorted((w['start'], w['end']) for w in reg if w.get('target') == 'node115'
                     and not w['id'].startswith('node115-w20-'))
        merged = []
        for s, e in ivs:
            if merged and s < merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], e))
            else:
                merged.append((s, e))
        own = sorted((w['start'], w['end']) for w in self.doc['windows'])
        for (a, b), (c, d) in zip(own, own[1:]):
            self.assertLessEqual(b, c)
        for s, e in own:
            i = bisect.bisect_right(merged, (s, float('inf')))
            self.assertFalse(i > 0 and merged[i - 1][1] > s, hex(s))
            self.assertFalse(i < len(merged) and merged[i][0] < e, hex(s))

    def test_records_resolve_through_byte_progress(self):
        for w, r in zip(self.doc['windows'], self.doc['records']):
            src = self.bodies[w['source']['offset']:w['source']['offset'] + w['end'] - w['start']]
            res = byte_progress.compare(src, self.tgt(w['start'], w['end']), r['relocations'])
            self.assertTrue(res['relocation_qualified'], w['id'])
            self.assertEqual(res['raw_equal_bytes'], r['raw_equal_bytes'], w['id'])
            self.assertEqual((r['start'], r['end']), (w['start'], w['end']))
            self.assertEqual(r['source_offset'], w['source']['offset'])
            self.assertEqual(r['source_body_sha256'], w['source']['body_sha256'])
            self.assertIsNotNone(self.mod.classify_symbol(r['symbol']), r['symbol'])

    def test_corruption_controls(self):
        w, r = self.doc['windows'][0], self.doc['records'][0]
        n = w['end'] - w['start']
        good = self.bodies[w['source']['offset']:w['source']['offset'] + n]
        tgt = self.tgt(w['start'], w['end'])
        self.assertTrue(byte_progress.compare(good, tgt, r['relocations'])['relocation_qualified'])
        masked = {k for x in r['relocations'] for k in range(x['offset'], x['offset'] + x['width'])}
        i = next(k for k in range(n) if k not in masked)
        body = bytearray(good)
        body[i] ^= 0x5a
        self.assertFalse(byte_progress.compare(bytes(body), tgt, r['relocations'])['relocation_qualified'])
        # Shifting the target extent by one byte must not match.
        shifted = self.tgt(w['start'] + 1, w['end'] + 1)
        self.assertFalse(byte_progress.compare(good, shifted, r['relocations'])['relocation_qualified'])
        # A corrupted bodies.bin must fail the end-to-end verifier.
        bad = bytearray(self.bodies)
        bad[w['source']['offset'] + i] ^= 0x5a
        with self.assertRaises(SystemExit):
            self.mod.verify(bodies_override=bytes(bad))
        # Tampered extent, foreign id prefix, extra key and dropped relocation must each be rejected.
        for mutate in (lambda d: d['windows'][0].__setitem__('end', d['windows'][0]['end'] + 1),
                       lambda d: d['windows'][0].__setitem__('id', 'node115-w20-other-' + d['windows'][0]['id'][-7:]),
                       lambda d: d['windows'][0].__setitem__('note', 'x'),
                       lambda d: d['records'][0]['relocations'].pop()):
            doc = copy.deepcopy(self.doc)
            mutate(doc)
            with self.assertRaises(SystemExit):
                self.mod.verify(doc=doc)
        # Orphan bytes appended to bodies.bin are rejected even with a matching digest.
        doc = copy.deepcopy(self.doc)
        padded = self.bodies + b'\x00'
        doc['summary']['bodies_bin_sha256'] = hashlib.sha256(padded).hexdigest()
        doc['summary']['bodies_bin_bytes'] = len(padded)
        with self.assertRaises(SystemExit):
            self.mod.verify(doc=doc, bodies_override=padded)

    def test_manifest(self):
        lines = (PACKET / 'MANIFEST.sha256').read_text().splitlines()
        listed = set()
        for line in lines:
            digest, rel = line.split(None, 1)
            rel = rel.lstrip('*')
            listed.add(rel)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        on_disk = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob('*')
                   if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual(on_disk - {'MANIFEST.sha256'}, listed)
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-wave20-sysroot-mono-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_sm/Cargo.toml', 'harness/bin_sm/src/main.rs', 'harness/bt_ord_types.json', 'harness/bt_types.json', 'harness/build.sh', 'harness/gen_harness.py', 'harness/lib_sm/Cargo.toml', 'harness/lib_sm/src/btl.rs', 'harness/lib_sm/src/ctx.rs', 'harness/lib_sm/src/gen_bt.rs', 'harness/lib_sm/src/gen_ctx.rs', 'harness/lib_sm/src/gen_vd.rs', 'harness/lib_sm/src/lib.rs', 'harness/lib_sm/src/vdq.rs', 'harness/vd_types.json', 'licenses.json', 'windows.json'])

    def test_no_personal_paths(self):
        for p in PACKET.rglob('*'):
            if p.is_file() and '__pycache__' not in p.parts:
                self.assertNotIn(b'/home/', p.read_bytes(), p)

    def test_licenses(self):
        lic = json.loads((PACKET / 'licenses.json').read_text())
        for crate in ('alloc', 'core', 'tikv-jemallocator 0.6.0'):
            self.assertTrue(any(k.startswith(crate) for k in lic), crate)

    def test_harness_is_safe_rust(self):
        for rel in ('harness/lib_sm/src/lib.rs', 'harness/lib_sm/src/btl.rs', 'harness/lib_sm/src/vdq.rs',
                    'harness/lib_sm/src/ctx.rs', 'harness/bin_sm/src/main.rs'):
            src = (PACKET / rel).read_text()
            self.assertIn('#![forbid(unsafe_code)]', src)
        for p in (PACKET / 'harness').rglob('*.rs'):
            self.assertNotIn('unsafe {', p.read_text(), p)


if __name__ == '__main__':
    unittest.main()
