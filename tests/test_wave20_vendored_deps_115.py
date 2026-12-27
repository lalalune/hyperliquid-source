"""Wave-20 vendored-deps census (RE-002) for node #115: verifier, counts, ids, overlap and corruption controls."""
import bisect
import copy
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-node115-wave20-vendored-deps-census'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PREFIX = 'node115-w20-vendored-deps-'


def load_census():
    spec = importlib.util.spec_from_file_location('w20_vendored_deps_census', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Wave20VendoredDepsCensus(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.C = load_census()
        cls.doc = json.loads((PACKET / 'windows.json').read_text())
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()

    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'bodies.bin', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_w20/Cargo.toml', 'harness/bin_w20/src/main.rs', 'harness/bin_w20b/Cargo.toml', 'harness/bin_w20b/src/main.rs', 'harness/bin_w20c/Cargo.toml', 'harness/bin_w20c/src/main.rs', 'harness/bin_w20f/Cargo.toml', 'harness/bin_w20f/src/main.rs', 'harness/bin_w20g/Cargo.toml', 'harness/bin_w20g/src/main.rs', 'harness/bin_w20h/Cargo.toml', 'harness/bin_w20h/src/main.rs', 'harness/bin_w20j/Cargo.toml', 'harness/bin_w20j/src/main.rs', 'harness/lib_w20/Cargo.toml', 'harness/lib_w20/src/lib.rs', 'harness/lib_w20b/Cargo.toml', 'harness/lib_w20b/src/lib.rs', 'harness/lib_w20c/Cargo.toml', 'harness/lib_w20c/src/lib.rs', 'harness/lib_w20f/Cargo.toml', 'harness/lib_w20f/src/lib.rs', 'harness/lib_w20g/Cargo.toml', 'harness/lib_w20g/src/lib.rs', 'harness/lib_w20h/Cargo.toml', 'harness/lib_w20h/src/lib.rs', 'harness/lib_w20j/Cargo.toml', 'harness/lib_w20j/src/lib.rs', 'licenses.json', 'windows.json'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            data = (PACKET / name.strip()).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), digest, name)

    def test_target_digest(self):
        self.assertEqual(self.doc['target']['sha256'], TARGET_SHA256)
        self.assertEqual(hashlib.sha256((ROOT / 'artifacts/node/115/hl-node').read_bytes()).hexdigest(), TARGET_SHA256)

    def test_verifier_passes_and_counts(self):
        n, total, raw = self.C.verify()
        s = self.doc['summary']
        self.assertEqual((n, total, raw), (s['window_count'], s['total_bytes'], s['raw_equal_bytes']))
        self.assertEqual(n, len(self.doc['windows']))
        self.assertGreater(n, 0)
        self.assertEqual(s['first_party_windows'], 0)
        self.assertEqual(sum(v['windows'] for v in s['by_crate'].values()), n)
        self.assertEqual(sum(v['bytes'] for v in s['by_crate'].values()), total)

    def test_ids_attribution_and_registry_shape(self):
        keys = {'id', 'label', 'component', 'dependency', 'target', 'start', 'end', 'target_body_sha256',
                'source', 'source_kind', 'boundary_basis', 'evidence', 'relocations'}
        ids = set()
        for i, w in enumerate(self.doc['windows']):
            self.assertEqual(set(w), keys)
            self.assertTrue(w['id'].startswith(PREFIX))
            self.assertNotIn(w['id'], ids)
            ids.add(w['id'])
            self.assertEqual(w['dependency'], 'vendored-crates')
            self.assertEqual(w['target'], 'node115')
            self.assertEqual(w['relocations']['pointer'], ['records', i, 'relocations'])
            rec = self.doc['records'][i]
            self.assertEqual((rec['start'], rec['end'], rec['source_offset'], rec['source_body_sha256']),
                             (w['start'], w['end'], w['source']['offset'], w['source']['body_sha256']))
            self.assertTrue(rec['dependency_identity'].startswith('vendored-crates:'))

    def test_no_overlap_with_registry_or_self(self):
        bw = json.loads((ROOT / 'research/byte-windows.json').read_text())
        # Pre-Wave-20 baseline; cross-packet overlap is owned by RE-001-node115-wave20-consolidation.
        occ = sorted((w['start'], w['end']) for w in bw['windows'] if w.get('target') == 'node115'
                     and not w['id'].startswith('node115-w20-'))
        starts = [s for s, _ in occ]
        prev = -1
        for w in self.doc['windows']:
            s, e = w['start'], w['end']
            self.assertGreaterEqual(s, prev)
            prev = e
            i = bisect.bisect_right(starts, s)
            if i > 0:
                self.assertLessEqual(occ[i - 1][1], s, w['id'])
            if i < len(occ):
                self.assertGreaterEqual(occ[i][0], e, w['id'])

    def test_corrupted_body_fails(self):
        w = self.doc['windows'][0]
        rels = self.doc['records'][0]['relocations']
        masked = {k for r in rels for k in range(r['offset'], r['offset'] + r['width'])}
        off = next(k for k in range(w['end'] - w['start']) if k not in masked)
        bad = bytearray(self.bodies)
        bad[w['source']['offset'] + off] ^= 0xFF
        doc = copy.deepcopy(self.doc)
        doc['summary']['bodies_bin_sha256'] = hashlib.sha256(bytes(bad)).hexdigest()
        with self.assertRaises(SystemExit):
            self.C.verify(windows_doc=doc, bodies=bytes(bad))

    def test_shifted_window_fails(self):
        doc = copy.deepcopy(self.doc)
        doc['windows'][0]['start'] += 1
        doc['records'][0]['start'] += 1
        with self.assertRaises(SystemExit):
            self.C.verify(windows_doc=doc, bodies=self.bodies)

    def test_crate_version_matches_node_locations(self):
        # A window labelled with one crate version must not reference node Locations from a
        # different versioned vendor directory of the same crate (e.g. hashbrown-0.16.1).
        for r in self.doc['records']:
            self.assertFalse(self.C.version_conflict(r['crate'], r['crate_version'], r['locations']), r['id'])
        self.assertTrue(self.C.version_conflict(
            'hashbrown', '0.15.2', ['/home/ubuntu/hl/code_Mainnet/z_vendor/hashbrown-0.16.1/src/raw/mod.rs:224']))
        self.assertFalse(self.C.version_conflict(
            'indexmap', '2.7.1', ['/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map/core.rs:1']))

    def test_mislabelled_version_rejected(self):
        doc = copy.deepcopy(self.doc)
        i = next(i for i, r in enumerate(doc['records']) if r['crate'] == 'hashbrown' and r['locations'])
        doc['records'][i]['crate_version'] = '0.16.1'
        with self.assertRaises(SystemExit):
            self.C.verify(windows_doc=doc, bodies=self.bodies)

    def test_first_party_attribution_rejected(self):
        doc = copy.deepcopy(self.doc)
        del doc['windows'][0]['dependency']
        with self.assertRaises(SystemExit):
            self.C.verify(windows_doc=doc, bodies=self.bodies)


if __name__ == '__main__':
    unittest.main()
