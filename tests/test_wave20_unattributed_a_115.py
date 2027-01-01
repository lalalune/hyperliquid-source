"""Tests for RE-001-node115-wave20-unattributed-a-census (node #115, a6e2897c...)."""
import copy
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-wave20-unattributed-a-census'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PREFIX = 'node115-w20-unattributed-a-'
EXPECTED = {'windows': 1571, 'bytes': 317587, 'raw_equal_bytes': 288280, 'raw_equal_windows': 0}
BODIES_SHA256 = 'db9ebd7711abad9c7a9fed562fdd2d6c6c1da21f1216b539ea5dffdeec4a1d97'
ENTRY_KEYS = {'id', 'label', 'component', 'dependency', 'target', 'start', 'end', 'target_body_sha256',
              'source', 'source_kind', 'boundary_basis', 'evidence', 'relocations'}

sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402


def packet_files():
    """Packet files as committed: git's view, not ignored byte-code caches.

    Loading census.py with importlib writes __pycache__/ beside it unless
    byte-code writing is off, so walking the directory depends on how the
    suite was started. Fall back to the walk only outside a git checkout.
    """
    try:
        out = subprocess.run(['git', 'ls-files', '-z', '--', str(PACKET)], cwd=ROOT,
                             capture_output=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return [p for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts]
    return [ROOT / rel for rel in out.decode().split('\0') if rel]


def load_census():
    spec = importlib.util.spec_from_file_location('w20_unattributed_a_census', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestWave20UnattributedA115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_census()
        cls.doc = json.loads((PACKET / 'windows.json').read_text())
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()
        cls.data, cls.text, cls.loc, cls.fde_by_start, cls.bylen = cls.mod.load_target()

    def test_verifier_end_to_end(self):
        summ = self.mod.verify(quiet=True)
        for k, v in EXPECTED.items():
            self.assertEqual(summ[k], v, k)
            self.assertEqual(self.doc['summary'][k], v, k)
        self.assertEqual(len(self.doc['windows']), EXPECTED['windows'])

    def test_digest_prefix_and_entry_shape(self):
        self.assertEqual(hashlib.sha256((ROOT / 'artifacts/node/115/hl-node').read_bytes()).hexdigest(), TARGET_SHA256)
        self.assertEqual(self.doc['target_sha256'], TARGET_SHA256)
        self.assertEqual(self.doc['window_prefix'], PREFIX)
        self.assertEqual(hashlib.sha256(self.bodies).hexdigest(), self.doc['bodies_sha256'])
        self.assertEqual(self.doc['bodies_sha256'], BODIES_SHA256)
        for i, w in enumerate(self.doc['windows']):
            self.assertEqual(set(w), ENTRY_KEYS, w['id'])
            self.assertTrue(w['id'].startswith(PREFIX))
            self.assertEqual(w['target'], 'node115')
            self.assertEqual(w['component'], 'foundation')
            self.assertIn(w['dependency'], ('rust-core', 'rust-alloc', 'rust-std', 'vendored-crates'))
            self.assertIs(type(w['start']), int)
            self.assertIs(type(w['end']), int)
            # relocation pointer resolves inside windows.json
            ref = w['relocations']
            self.assertEqual(ref['path'], w['evidence'])
            value = self.doc
            for k in ref['pointer']:
                value = value[k]
            rec = self.doc['records'][i]
            self.assertIs(value, rec['relocations'])
            self.assertEqual(rec['id'], w['id'])
            for r in rec['relocations']:
                self.assertEqual(r['width'], 4)
                self.assertIn(r['kind'], (2, 4, 9, 41, 42))

    def test_complete_fde_extents_from_index(self):
        tsv = ROOT / 'work/index/node-115-fde.tsv'
        if tsv.is_file():
            ext = {}
            for line in tsv.read_text().splitlines()[1:]:
                f = line.split('\t')
                if f[3] == '.text':
                    ext[int(f[0], 16)] = int(f[1], 16)
        else:
            ext = self.fde_by_start
        for w in self.doc['windows']:
            self.assertEqual(ext.get(w['start']), w['end'], w['id'])

    def test_no_overlap_with_registry_or_each_other(self):
        reg = json.loads((ROOT / 'research/byte-windows.json').read_text())['windows']
        iv = sorted((w['start'], w['end']) for w in reg
                    if w.get('target') == 'node115' and not w['id'].startswith('node115-w20-'))
        prev = -1
        ids = set()
        for w in self.doc['windows']:
            self.assertNotIn(w['id'], ids)
            ids.add(w['id'])
            self.assertGreaterEqual(w['start'], prev)
            prev = w['end']
            self.assertFalse(self.mod.overlaps(iv, w['start'], w['end']), w['id'])

    def test_corruption_controls_fail(self):
        w = min(self.doc['windows'], key=lambda x: (-(x['end'] - x['start']), x['start'], x['end']))
        idx = self.doc['windows'].index(w)
        rec = self.doc['records'][idx]
        n = w['end'] - w['start']
        body = self.bodies[w['source']['offset']:w['source']['offset'] + n]
        tgt = self.mod.tslice(self.data, self.text, w['start'], n)
        self.assertTrue(byte_progress.compare(body, tgt, rec['relocations'])['relocation_qualified'])
        masked = {k for r in rec['relocations'] for k in range(r['offset'], r['offset'] + 4)}
        flip = next(i for i in range(n) if i not in masked)
        bad = bytearray(body)
        bad[flip] ^= 0xff
        self.assertFalse(byte_progress.compare(bytes(bad), tgt, rec['relocations'])['relocation_qualified'])
        bad_t = bytearray(tgt)
        bad_t[flip] ^= 0x01
        self.assertFalse(byte_progress.compare(body, bytes(bad_t), rec['relocations'])['relocation_qualified'])
        shifted = self.mod.tslice(self.data, self.text, w['start'] + 1, n)
        self.assertFalse(byte_progress.compare(body, shifted, rec['relocations'])['relocation_qualified'])
        if rec['relocations'] and body != tgt:
            self.assertFalse(byte_progress.compare(body, tgt, [])['relocation_qualified'])
        # verifier-level controls: corrupted bodies.bin, tampered extent, wrong prefix, dropped relocations
        bad_bodies = bytearray(self.bodies)
        bad_bodies[w['source']['offset'] + flip] ^= 0xff
        with self.assertRaises(SystemExit):
            self.mod.verify(quiet=True, bodies=bytes(bad_bodies))
        doc = copy.deepcopy(self.doc)
        doc['windows'][0]['end'] += 1
        with self.assertRaises(SystemExit):
            self.mod.verify(quiet=True, doc=doc)
        doc = copy.deepcopy(self.doc)
        doc['windows'][0]['id'] = doc['windows'][0]['id'].replace(PREFIX, 'node115-w20-other-')
        with self.assertRaises(SystemExit):
            self.mod.verify(quiet=True, doc=doc)
        doc = copy.deepcopy(self.doc)
        doc['records'][idx]['relocations'] = []
        with self.assertRaises(SystemExit):
            self.mod.verify(quiet=True, doc=doc)

    def test_tier_accounting(self):
        b = self.doc['summary']['breakdown']
        total = sum(v['windows'] for k, v in b.items() if k.startswith('tier:'))
        self.assertEqual(total, len(self.doc['windows']))
        for rec in self.doc['records']:
            self.assertIn(rec['tier'], self.mod.TIERS)
            self.assertIn(rec['start'], rec['hits'])
            if rec['tier'] == 'unique_fde':
                self.assertEqual(len(rec['hits']), 1)

    def test_harness_set_and_no_personal_paths(self):
        hmap = self.mod.harness_map()
        on_disk = {p.name for p in (PACKET / 'harness').iterdir() if p.is_dir()}
        self.assertEqual(on_disk, set(hmap))
        used = {r['harness'] for r in self.doc['records']}
        self.assertLessEqual(used, set(hmap))
        files = packet_files()
        self.assertIn(PACKET / 'census.py', files)
        for p in files:
            self.assertNotIn('__pycache__', p.parts, p)
            self.assertNotIn('target', p.relative_to(PACKET).parts, p)
            if p.is_file() and p.suffix in ('.py', '.md', '.json', '.toml', '.rs', '.lock', '.sha256'):
                txt = p.read_text(errors='replace')
                self.assertIsNone(re.search(r'/home/(?!ubuntu/hl/)', txt), p)

    def test_manifest(self):
        lines = [l.split(None, 1) for l in (PACKET / 'MANIFEST.sha256').read_text().splitlines() if l.strip()]
        self.assertGreater(len(lines), 5)
        listed = set()
        for digest, rel in lines:
            rel = rel.strip().lstrip('*')
            listed.add(rel)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        files = {p.relative_to(PACKET).as_posix() for p in packet_files()}
        self.assertEqual(files - {'MANIFEST.sha256'}, listed)


if __name__ == '__main__':
    unittest.main()
