"""RE-004 (#3908 Batch 16): node #115 `assets` token flag map FDE byte matches."""
import bisect
import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-i3908-b16-token-flag-maps'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PREFIX = 'node115-fp-i3908-b16-assets-'

sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402


def load_census():
    spec = importlib.util.spec_from_file_location('i3908_b16_census', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AssetsI3908B16TokenFlagMapsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.census = load_census()
        cls.doc = json.loads((PACKET / 'windows.json').read_text(encoding='utf-8'))
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()

    def test_verifier_passes(self):
        n, total, raw = self.census.verify(quiet=True)
        self.assertEqual(n, 1)
        self.assertEqual(total, 618)
        self.assertEqual(raw, 574)
        self.assertEqual(n, self.doc['summary']['windows'])
        self.assertEqual(total, self.doc['summary']['bytes'])
        self.assertEqual(raw, self.doc['summary']['raw_equal_bytes'])
        self.assertEqual(self.doc['summary']['superseded_windows'], 1)
        self.assertEqual(self.doc['summary']['superseded_bytes'], 618)

    def test_superseded_duplicate_preserves_canonical_owner(self):
        self.assertEqual([w['start'] for w in self.doc['windows']], [0x54c8710])
        superseded, = self.doc['superseded_windows']
        self.assertEqual(superseded['start'], 0x54c8980)
        self.assertEqual(superseded['end'], 0x54c8bea)
        self.assertEqual(superseded['superseded_by'], 'node115-dcopy-54c8980')
        reg = byte_progress.load_registry(ROOT, 'research/byte-windows.json')['windows']
        active_b16 = [w for w in reg if w['id'].startswith(PREFIX)]
        self.assertEqual([w['id'] for w in active_b16], ['node115-fp-i3908-b16-assets-54c8710'])
        canonical, = [w for w in reg if w['id'] == 'node115-dcopy-54c8980']
        for key in ('start', 'end', 'target_body_sha256'):
            self.assertEqual(canonical[key], superseded[key])
        cur = canonical
        while cur['evidence'] != superseded['superseded_by_evidence'] and 'prior_candidate' in cur:
            cur = cur['prior_candidate']
        self.assertEqual(cur['source']['body_sha256'], superseded['source']['body_sha256'])
        self.assertEqual(cur['evidence'], superseded['superseded_by_evidence'])

    def test_broken_supersession_lineage_fails(self):
        doc = json.loads(json.dumps(self.doc))
        doc['superseded_windows'][0]['superseded_by_evidence'] = self.doc['superseded_windows'][0]['evidence']
        with self.assertRaises(ValueError):
            self.census.verify(doc=doc, bodies=self.bodies, quiet=True)

    def test_digest_prefix_and_attribution(self):
        self.assertEqual(self.doc['target']['sha256'], DIGEST)
        self.assertEqual(self.census.TARGET_SHA256, DIGEST)
        for w in self.doc['windows']:
            self.assertTrue(w['id'].startswith(PREFIX))
            self.assertEqual(w['component'], 'assets')
            self.assertEqual(w['target'], 'node115')
        deps = {w['start']: w['dependency'] for w in self.doc['windows'] if 'dependency' in w}
        self.assertEqual(deps, {})

    def test_foreign_dependency_tag_fails(self):
        doc = json.loads(json.dumps(self.doc))
        doc['windows'][0]['dependency'] = 'rust-core'
        with self.assertRaises(ValueError):
            self.census.verify(doc=doc, bodies=self.bodies, quiet=True)

    def test_no_overlap_with_registry_or_self(self):
        reg = byte_progress.load_registry(ROOT, 'research/byte-windows.json')['windows']
        occ = sorted(
            (w['start'], w['end'])
            for w in reg
            if w.get('target') == 'node115' and not w['id'].startswith(PREFIX)
        )
        prev = -1
        for w in self.doc['windows']:
            s, e = w['start'], w['end']
            self.assertGreaterEqual(s, prev)
            prev = e
            i = bisect.bisect_right(occ, (s, float('inf')))
            self.assertFalse(i > 0 and occ[i - 1][1] > s, w['id'])
            self.assertFalse(i < len(occ) and occ[i][0] < e, w['id'])

    def test_manifest_hashes_match(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-i3908-b16-token-flag-maps/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/apply.rs', 'harness/l1/src/err.rs', 'harness/l1/src/flagmap.rs', 'harness/l1/src/flags.rs', 'harness/l1/src/lib.rs', 'harness/l1/src/meta.rs', 'harness/l1/src/spot_meta.rs', 'harness/one/Cargo.toml', 'harness/one/src/lib.rs', 'offline.log', 'windows.json'])
        manifest = (PACKET / 'MANIFEST.sha256').read_text(encoding='utf-8').splitlines()
        self.assertGreaterEqual(len(manifest), 10)
        for line in manifest:
            want, rel = line.split('  ', 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, f'MANIFEST digest mismatch for {rel}')

    def test_corrupted_non_relocation_byte_fails(self):
        for idx, w in enumerate(self.doc['windows']):
            rels = self.doc['relocations'][idx]
            masked = {k for r in rels for k in range(r['offset'], r['offset'] + 4)}
            off = next(k for k in range(w['end'] - w['start']) if k not in masked)
            bad = bytearray(self.bodies)
            bad[w['source']['offset'] + off] ^= 0xff
            doc = json.loads(json.dumps(self.doc))
            doc['summary']['bodies_bin_sha256'] = self.census.sha(bytes(bad))
            for x in doc['windows']:
                if x['source']['offset'] == w['source']['offset']:
                    x['source']['body_sha256'] = self.census.sha(
                        bytes(bad[x['source']['offset']:x['source']['offset'] + x['end'] - x['start']])
                    )
            with self.assertRaises(ValueError, msg=f'Corrupted byte in {w["id"]} did not fail'):
                self.census.verify(doc=doc, bodies=bytes(bad), quiet=True)

    def test_shifted_fde_bounds_fail(self):
        doc = json.loads(json.dumps(self.doc))
        doc['windows'][0]['start'] += 1
        with self.assertRaises(ValueError):
            self.census.verify(doc=doc, bodies=self.bodies, quiet=True)

    def test_staged_byte_progress_load_coverage(self):
        components = json.loads((ROOT / 'research/components.json').read_text(encoding='utf-8'))['components']
        base = byte_progress.load_registry(ROOT, 'research/byte-windows.json')
        rel = PACKET.relative_to(ROOT).as_posix()
        ev = dict(base['evidence_sha256'])
        for name in ('README.md', 'bodies.bin', 'windows.json'):
            ev[f'{rel}/{name}'] = hashlib.sha256((PACKET / name).read_bytes()).hexdigest()
        existing_ids = {w['id'] for w in base['windows']}
        wins = list(base['windows'])
        for w in self.doc['windows']:
            if w['id'] not in existing_ids:
                wins.append(w)
        staged = dict(base)
        staged['evidence_sha256'] = ev
        staged['windows'] = wins
        with tempfile.TemporaryDirectory(prefix='i3908-b16-stage-', dir=ROOT / 'work') as td:
            reg_path = Path(td) / 'byte-windows.json'
            reg_path.write_text(json.dumps(staged), encoding='utf-8')
            cov = byte_progress.load_coverage(ROOT, reg_path.relative_to(ROOT).as_posix(), components)
        by_id = {w['id']: w for w in cov['windows']}
        for w in self.doc['windows']:
            row = by_id[w['id']]
            self.assertTrue(row['relocation_qualified'])
            self.assertEqual(row['non_relocation_difference_offsets'], [])


if __name__ == '__main__':
    unittest.main()
