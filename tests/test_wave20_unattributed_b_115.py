"""RE-001 Wave-20 unattributed-b census (node #115): verifier, attribution and corruption controls."""
import bisect
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-wave20-unattributed-b-census'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PREFIX = 'node115-w20-unattributed-b-'
ENTRY_KEYS = {'id', 'label', 'component', 'dependency', 'target', 'start', 'end', 'target_body_sha256',
              'source', 'source_kind', 'boundary_basis', 'evidence', 'relocations'}


def load_census():
    spec = importlib.util.spec_from_file_location('w20_unb_census', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Wave20UnattributedBTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.census = load_census()
        cls.doc = json.loads((PACKET / 'windows.json').read_text())
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()

    def test_target_digest(self):
        data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), DIGEST)
        self.assertEqual(self.doc['target_sha256'], DIGEST)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-wave20-unattributed-b-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['./README.md', './bodies.bin', './census.py', './generators/gen_coll.py', './generators/gen_drops.py', './generators/gen_drops2.py', './generators/gen_probe.py', './harness/Cargo.lock', './harness/Cargo.toml', './harness/bin_w20/Cargo.toml', './harness/bin_w20/src/main.rs', './harness/lib_coll1/Cargo.toml', './harness/lib_coll2/Cargo.toml', './harness/lib_coll2/src/lib.rs', './harness/lib_probe/Cargo.toml', './harness/lib_probe/src/gen.rs', './harness/lib_probe/src/gen_drops2.rs', './harness/lib_probe/src/lib.rs', './harness/lib_w20/Cargo.toml', './harness/lib_w20/src/drops.rs', './harness/lib_w20/src/gen_drops.rs', './harness/lib_w20/src/lib.rs', './licenses.json', './windows.json'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            name = name.lstrip('*')
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_verifier_passes(self):
        n, total, raw = self.census.verify()
        self.assertEqual(n, self.doc['window_count'])
        self.assertEqual(total, self.doc['total_bytes'])
        self.assertEqual(raw, self.doc['raw_equal_bytes'])
        self.assertGreater(n, 0)

    def test_exact_recorded_counts(self):
        # Pinned to the README result table (packet finalized from on-disk state).
        self.assertEqual(self.doc['window_count'], 2758)
        self.assertEqual(len(self.doc['windows']), 2758)
        self.assertEqual(self.doc['total_bytes'], 597482)
        self.assertEqual(self.doc['raw_equal_bytes'], 553058)
        self.assertEqual(self.doc['unique_templates'], 215)
        self.assertEqual(len(self.bodies), 50762)
        self.assertEqual(self.doc['bodies_bin_sha256'], hashlib.sha256(self.bodies).hexdigest())
        by_dep = {k: (v['windows'], v['bytes']) for k, v in self.doc['by_dependency'].items()}
        self.assertEqual(by_dep, {'rust-core': (2100, 371576), 'rust-alloc': (656, 225430), 'rust-std': (2, 476)})
        self.assertEqual(len({w['id'] for w in self.doc['windows']}), 2758)

    def test_entries_are_registry_shaped(self):
        for i, w in enumerate(self.doc['windows']):
            self.assertEqual(set(w), ENTRY_KEYS, w['id'])
            self.assertTrue(w['id'].startswith(PREFIX))
            self.assertEqual(w['target'], 'node115')
            self.assertEqual(w['component'], 'foundation')
            self.assertIn(w['dependency'], ('rust-core', 'rust-alloc', 'rust-std'))
            self.assertIsInstance(w['start'], int)
            self.assertIsInstance(w['end'], int)
            self.assertEqual(w['relocations']['pointer'], ['records', i, 'relocations'])
            rec = self.doc['records'][i]
            self.assertEqual((rec['start'], rec['end'], rec['source_offset'], rec['source_body_sha256']),
                             (w['start'], w['end'], w['source']['offset'], w['source']['body_sha256']))

    def test_no_overlap_with_registry_or_self(self):
        reg = json.loads((ROOT / 'research/byte-windows.json').read_text())['windows']
        iv = sorted((w['start'], w['end']) for w in reg if w['target'] == 'node115'
                    and not w['id'].startswith(PREFIX))
        prev = -1
        for w in self.doc['windows']:
            s, e = w['start'], w['end']
            self.assertGreaterEqual(s, prev)
            prev = e
            k = bisect.bisect_right(iv, (s, float('inf')))
            self.assertFalse(k > 0 and iv[k - 1][1] > s, w['id'])
            self.assertFalse(k < len(iv) and iv[k][0] < e, w['id'])

    def test_harness_functions_never_credited(self):
        for rec in self.doc['records']:
            self.assertIsNotNone(self.census.classify_symbol(rec['source_symbol']))
            self.assertNotRegex(rec['source_symbol'], r'^_ZN1[45]hl_w20_unb_')
        self.assertIsNone(self.census.classify_symbol('_ZN14hl_w20_unb_lib3e0117h0458d898ab6f1b9fE'))

    def test_corrupted_body_fails(self):
        w = self.doc['windows'][0]
        rec = self.doc['records'][0]
        masked = {k for r in rec['relocations'] for k in range(r['offset'], r['offset'] + r['width'])}
        pos = next(k for k in range(w['end'] - w['start']) if k not in masked)
        bad = bytearray(self.bodies)
        bad[w['source']['offset'] + pos] ^= 0xFF
        with self.assertRaises(SystemExit):
            self.census.verify(bodies_override=bytes(bad))
        # Direct compare control: the corrupted body is not relocation-qualified.
        data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        text, _, _ = self.census.load_node115_elf(data)
        off = text['offset'] + w['start'] - text['address']
        tgt = data[off:off + w['end'] - w['start']]
        body = bytes(bad[w['source']['offset']:w['source']['offset'] + len(tgt)])
        self.assertFalse(self.census.compare(body, tgt, rec['relocations'])['relocation_qualified'])

    def test_shifted_extent_fails(self):
        w = self.doc['windows'][0]
        data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        text, _, fde = self.census.load_node115_elf(data)
        self.assertEqual(fde.get(w['start']), w['end'])
        self.assertNotEqual(fde.get(w['start'] + 1), w['end'])


if __name__ == '__main__':
    unittest.main()
