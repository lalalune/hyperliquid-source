"""Wave-20 `rmp-serde-b` bucket census (RE-005) for node #115.

Runs the packet verifier and checks counts, target digest, window prefix and schema,
no overlap with research/byte-windows.json (or within the packet), the MANIFEST, and
corruption / boundary-shift negative controls.
"""
import bisect
import hashlib
import importlib.util
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-wave20-rmp-serde-b-census'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PREFIX = 'node115-w20-rmp-serde-b-'
EXPECTED_WINDOWS = 155
EXPECTED_BYTES = 142481
EXPECTED_RAW_EQUAL = 134599
EXPECTED_UNIQUE_BODIES = 76
EXPECTED_BY_HARNESS = {'harness': 129, 'harness_c': 26}


def load_census():
    sys.dont_write_bytecode = True  # keep the packet free of __pycache__
    spec = importlib.util.spec_from_file_location('w20b_census', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Wave20RmpSerdeB115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.census = load_census()
        cls.doc = json.loads((PACKET / 'windows.json').read_text())
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()

    def test_target_digest(self):
        data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), TARGET_SHA256)
        self.assertEqual(self.doc['target_sha256'], TARGET_SHA256)

    def test_verifier_passes_and_counts(self):
        n, total, raw = self.census.verify(quiet=True)
        s = self.doc['summary']
        self.assertEqual((n, total, raw), (EXPECTED_WINDOWS, EXPECTED_BYTES, EXPECTED_RAW_EQUAL))
        self.assertEqual((s['windows'], s['bytes'], s['raw_equal_bytes']), (n, total, raw))
        self.assertEqual(n, len(self.doc['windows']))
        self.assertEqual(sum(w['end'] - w['start'] for w in self.doc['windows']), total)
        self.assertEqual(s['location_proven_windows'], n)
        self.assertEqual(s['rejected_first_party_location'], 0)
        self.assertEqual(hashlib.sha256(self.bodies).hexdigest(), s['bodies_bin_sha256'])
        self.assertEqual(s['unique_bodies'], EXPECTED_UNIQUE_BODIES)
        self.assertEqual(len({r['source_body_sha256'] for r in self.doc['records']}), EXPECTED_UNIQUE_BODIES)
        self.assertEqual({k: v['windows'] for k, v in s['by_harness'].items()}, EXPECTED_BY_HARNESS)
        self.assertEqual(sum(len(r['relocations']) for r in self.doc['records']),
                         sum(s['relocation_fields'].values()))

    def test_fde_index_extents(self):
        tsv = ROOT / 'work/index/node-115-fde.tsv'
        if not tsv.is_file():
            self.skipTest('work/index/node-115-fde.tsv not generated (make index)')
        ends = {}
        for line in tsv.read_text().splitlines()[1:]:
            f = line.split('\t')
            if f[3] == '.text':
                ends.setdefault(int(f[0], 16), []).append(int(f[1], 16))
        for w in self.doc['windows']:
            self.assertEqual(ends.get(w['start']), [w['end']], w['id'])

    def test_prefix_schema_and_attribution(self):
        keys = ['id', 'label', 'component', 'dependency', 'target', 'start', 'end', 'target_body_sha256',
                'source', 'source_kind', 'boundary_basis', 'evidence', 'relocations']
        existing = json.loads((ROOT / 'research/byte-windows.json').read_text())['windows']
        sample = next(w for w in existing if w.get('dependency') == 'vendored-crates')
        self.assertEqual(set(keys), set(sample))
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-node115-wave20-rmp-serde-b-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'bucket_fdes.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_rmpb/Cargo.toml', 'harness/bin_rmpb/src/main.rs', 'harness/fam_wm/Cargo.toml', 'harness/fam_wm/src/lib.rs', 'harness/fam_wm2/Cargo.toml', 'harness/fam_wm2/src/lib.rs', 'harness/lib_rmpb/Cargo.toml', 'harness/lib_rmpb/src/lib.rs', 'harness_c/Cargo.lock', 'harness_c/Cargo.toml', 'harness_c/bin_w20c/Cargo.toml', 'harness_c/bin_w20c/src/main.rs', 'harness_c/fam_dq/Cargo.toml', 'harness_c/fam_dq/src/lib.rs', 'harness_c/fam_dqt0/Cargo.toml', 'harness_c/fam_dqt0/src/lib.rs', 'harness_c/fam_dqt1/Cargo.toml', 'harness_c/fam_dqt1/src/lib.rs', 'harness_c/fam_dqt2/Cargo.toml', 'harness_c/fam_dqt2/src/lib.rs', 'harness_c/fam_dqt3/Cargo.toml', 'harness_c/fam_dqt3/src/lib.rs', 'harness_c/fam_dqt4/Cargo.toml', 'harness_c/fam_dqt4/src/lib.rs', 'harness_c/fam_dqt5/Cargo.toml', 'harness_c/fam_dqt5/src/lib.rs', 'harness_c/fam_dqt6/Cargo.toml', 'harness_c/fam_dqt6/src/lib.rs', 'harness_c/fam_dqt7/Cargo.toml', 'harness_c/fam_dqt7/src/lib.rs', 'harness_c/fam_fl/Cargo.toml', 'harness_c/fam_fl/src/lib.rs', 'harness_c/fam_nv/Cargo.toml', 'harness_c/fam_nv/src/lib.rs', 'harness_c/fam_vs/Cargo.toml', 'harness_c/fam_vs/src/lib.rs', 'harness_c/lib_w20c/Cargo.toml', 'harness_c/lib_w20c/src/lib.rs', 'licenses.json', 'windows.json'])
        for i, (w, r) in enumerate(zip(self.doc['windows'], self.doc['records'])):
            self.assertEqual(list(w), keys)
            self.assertEqual(w['id'], f"{PREFIX}{w['start']:x}")
            self.assertEqual(w['dependency'], 'vendored-crates')
            self.assertEqual(w['component'], 'foundation')
            self.assertEqual(w['target'], 'node115')
            self.assertIsInstance(w['start'], int)
            self.assertIsInstance(w['end'], int)
            self.assertTrue(0x2c00000 <= w['start'] < 0x4400000)
            self.assertEqual(w['relocations']['pointer'], ['records', i, 'relocations'])
            self.assertIn(r['crate'], ('rmp-serde', 'serde_core', 'rmp'))
            self.assertNotIn('drop_in_place', r['source_symbol'])
            self.assertFalse(any('/home/ubuntu/hl/' in l and 'z_vendor/' not in l for l in r['locations']))

    def test_no_overlap_with_registered_windows(self):
        existing = json.loads((ROOT / 'research/byte-windows.json').read_text())['windows']
        occ = sorted((w['start'], w['end']) for w in existing
                     if w.get('target') == 'node115' and not w['id'].startswith('node115-w20-'))
        ids = {w['id'] for w in existing if not w['id'].startswith('node115-w20-')}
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

    def test_no_stale_or_personal_files(self):
        self.assertFalse(list(PACKET.rglob('__pycache__')))
        self.assertFalse(list(PACKET.rglob('target')))
        for path in PACKET.rglob('*'):
            if path.is_file() and path.suffix in ('.md', '.py', '.rs', '.toml', '.json', '.lock', '.sha256'):
                # Only the target's embedded panic-Location prefix may name a home directory.
                self.assertIsNone(re.search(r'/home/(?!ubuntu/hl/)|/Users/', path.read_text()), str(path))
        listed = {l.split('  ', 1)[1] for l in (PACKET / 'MANIFEST.sha256').read_text().splitlines() if l.strip()}
        on_disk = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob('*') if p.is_file()}
        self.assertEqual(on_disk - {'MANIFEST.sha256'}, listed)

    def test_manifest(self):
        lines = (PACKET / 'MANIFEST.sha256').read_text().split('\n')
        entries = [l.split('  ', 1) for l in lines if l.strip()]
        names = {n for _, n in entries}
        for required in ('census.py', 'windows.json', 'bodies.bin', 'bucket_fdes.json', 'licenses.json',
                         'README.md', 'harness/Cargo.lock', 'harness/lib_rmpb/src/lib.rs', 'harness/fam_wm/src/lib.rs',
                         'harness/fam_wm2/src/lib.rs', 'harness_c/Cargo.lock'):
            self.assertIn(required, names)
        for digest, name in entries:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_harness_forbids_unsafe(self):
        srcs = sorted(PACKET.glob('harness/*/src/*.rs')) + sorted(PACKET.glob('harness_c/*/src/*.rs'))
        self.assertGreaterEqual(len(srcs), 16)
        for path in srcs:
            src = path.read_text()
            self.assertIn('#![forbid(unsafe_code)]', src)
            self.assertNotIn('unsafe ', src)

    def _verify_mutated(self, mutate_doc, bodies=None):
        doc = json.loads(json.dumps(self.doc))
        mutate_doc(doc)
        with tempfile.TemporaryDirectory() as td:
            wpath = Path(td) / 'windows.json'
            wpath.write_text(json.dumps(doc))
            bpath = None
            if bodies is not None:
                bpath = Path(td) / 'bodies.bin'
                bpath.write_bytes(bodies)
            with self.assertRaises(SystemExit) as cm:
                self.census.verify(windows_path=wpath, bodies_path=bpath, quiet=True)
        return str(cm.exception)

    def test_corruption_control(self):
        # Flip one non-relocation byte of a compiled body; re-seal every digest so that only
        # the byte comparison against the target can reject it.
        w = self.doc['windows'][0]
        rec = self.doc['records'][0]
        masked = {k for r in rec['relocations'] for k in range(r['offset'], r['offset'] + 4)}
        flip = next(i for i in range(w['end'] - w['start']) if i not in masked)
        bad = bytearray(self.bodies)
        bad[w['source']['offset'] + flip] ^= 0xFF
        bad = bytes(bad)

        def mutate(doc):
            doc['summary']['bodies_bin_sha256'] = hashlib.sha256(bad).hexdigest()
            for x, r in zip(doc['windows'], doc['records']):
                o, n = x['source']['offset'], x['end'] - x['start']
                x['source']['body_sha256'] = hashlib.sha256(bad[o:o + n]).hexdigest()
                r['source_body_sha256'] = x['source']['body_sha256']
        msg = self._verify_mutated(mutate, bodies=bad)
        self.assertIn('compare() failed', msg)

    def test_boundary_shift_control(self):
        def mutate(doc):
            doc['windows'][0]['start'] += 1
        self._verify_mutated(mutate)

    def test_relocation_mask_control(self):
        # Dropping the relocation records must expose the masked call/RIP fields as differences.
        def mutate(doc):
            doc['records'][0]['relocations'] = []
        msg = self._verify_mutated(mutate)
        self.assertIn('compare() failed', msg)


if __name__ == '__main__':
    unittest.main()
