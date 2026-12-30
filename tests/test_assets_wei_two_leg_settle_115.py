"""RE-004 (#3908): node #115 two-leg Wei settle FDE matches (0x2c619b0 and 0x55debb0, 371 B each)."""
import bisect
import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-node115-wei-two-leg-settle'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PREFIX = 'node115-re004-wei-settle-assets-'

sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402


def load_census():
    spec = importlib.util.spec_from_file_location('re004_wei_settle_census', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AssetsWeiTwoLegSettleTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.census = load_census()
        cls.doc = json.loads((PACKET / 'windows.json').read_text(encoding='utf-8'))
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()

    def test_verifier_passes(self):
        n, total, raw = self.census.verify(quiet=True)
        self.assertEqual(n, 2)
        self.assertEqual(total, 742)
        self.assertEqual(raw, 693)
        self.assertEqual(n, self.doc['summary']['windows'])
        self.assertEqual(total, self.doc['summary']['bytes'])
        self.assertEqual(raw, self.doc['summary']['raw_equal_bytes'])

    def test_digest_prefix_and_first_party_metadata(self):
        self.assertEqual(self.doc['target']['sha256'], DIGEST)
        self.assertEqual(self.census.TARGET_SHA256, DIGEST)
        for w in self.doc['windows']:
            self.assertTrue(w['id'].startswith(PREFIX))
            self.assertEqual(w['component'], 'assets')
            self.assertEqual(w['target'], 'node115')
            self.assertNotIn('dependency', w)
            self.assertEqual(w['source_kind'], 'first-party clean-room rebuild')

    def test_no_overlap_with_registry_or_self(self):
        reg = byte_progress.load_registry(ROOT)['windows']
        prev = -1
        for idx, w in enumerate(self.doc['windows']):
            canonical_id = self.census.validate_canonical_window(w, self.doc['relocations'][idx])
            occ = sorted(
                (x['start'], x['end'])
                for x in reg
                if x.get('target') == 'node115' and not x['id'].startswith(PREFIX)
                and x['id'] != canonical_id
            )
            s, e = w['start'], w['end']
            self.assertGreaterEqual(s, prev)
            prev = e
            i = bisect.bisect_right(occ, (s, float('inf')))
            self.assertFalse(i > 0 and occ[i - 1][1] > s, w['id'])
            self.assertFalse(i < len(occ) and occ[i][0] < e, w['id'])

    def test_canonical_window_alias_controls(self):
        self.assertEqual(
            self.doc['windows'][1]['canonical_window'],
            self.census.CANONICAL_WINDOWS[0x55debb0],
        )
        for mutation in ('missing', 'wrong-id', 'wrong-pointer'):
            doc = json.loads(json.dumps(self.doc))
            alias = doc['windows'][1]['canonical_window']
            if mutation == 'missing':
                del doc['windows'][1]['canonical_window']
            elif mutation == 'wrong-id':
                alias['id'] = 'node115-dcopy-not-the-canonical-window'
            else:
                alias['pointer'][1] += 1
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.census.verify(doc=doc, bodies=self.bodies, quiet=True)

    def test_manifest_hashes_match(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-node115-wei-two-leg-settle/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.py', 'compare.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/lib.rs', 'harness/l1/src/qtys/Cargo.toml', 'harness/l1/src/qtys/impl_wei.rs', 'harness/l1/src/qtys/mod.rs', 'harness/l1/src/wr.rs', 'offline.log', 'windows.json'])
        manifest = (PACKET / 'MANIFEST.sha256').read_text(encoding='utf-8').splitlines()
        self.assertGreaterEqual(len(manifest), 8)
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

    def test_extent_and_relocations(self):
        got = [(w['start'], w['end'], len(r)) for w, r in zip(self.doc['windows'], self.doc['relocations'])]
        self.assertEqual(got, [(0x2c619b0, 0x2c61b23, 8), (0x55debb0, 0x55ded23, 8)])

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
        base_by_id = {w['id']: w for w in base['windows']}
        wins = list(base['windows'])
        for w in self.doc['windows']:
            canonical_id = w.get('canonical_window', {}).get('id')
            staged_window = base_by_id[canonical_id] if canonical_id else w
            if staged_window['id'] not in existing_ids:
                wins.append(staged_window)
                existing_ids.add(staged_window['id'])
        staged = dict(base)
        staged['evidence_sha256'] = ev
        staged['windows'] = wins
        with tempfile.TemporaryDirectory(prefix='re004-wei-settle-stage-', dir=ROOT / 'work') as td:
            reg_path = Path(td) / 'byte-windows.json'
            reg_path.write_text(json.dumps(staged), encoding='utf-8')
            cov = byte_progress.load_coverage(ROOT, reg_path.relative_to(ROOT).as_posix(), components)
        by_id = {w['id']: w for w in cov['windows']}
        for w in self.doc['windows']:
            row_id = w.get('canonical_window', {}).get('id', w['id'])
            row = by_id[row_id]
            self.assertTrue(row['relocation_qualified'])
            self.assertEqual(row['non_relocation_difference_offsets'], [])
            extent_rows = [
                x for x in cov['windows']
                if x['target'] == 'node115' and x['start'] == w['start'] and x['end'] == w['end']
            ]
            self.assertEqual([x['id'] for x in extent_rows], [row_id])
            if row_id != w['id']:
                self.assertNotIn(w['id'], by_id)


if __name__ == '__main__':
    unittest.main()
