"""RE-007 (#3925 batch 7): node #115 vaults complete-FDE matches."""
import bisect
import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-007-node115-vaults-identity-batch-7'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PREFIX = 'node115-i3925-b7-vaults-'

sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402


def load_census():
    spec = importlib.util.spec_from_file_location('i3925_b7_census', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class VaultsI3925IdentityBatch7Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.census = load_census()
        cls.doc = json.loads((PACKET / 'windows.json').read_text(encoding='utf-8'))
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()

    def test_verifier_passes(self):
        n, total, raw = self.census.verify(quiet=True)
        self.assertEqual(n, 1)
        self.assertEqual(total, 148)
        self.assertEqual(n, self.doc['summary']['windows'])
        self.assertEqual(total, self.doc['summary']['bytes'])
        self.assertEqual(raw, self.doc['summary']['raw_equal_bytes'])

    def test_digest_prefix_and_first_party_metadata(self):
        self.assertEqual(self.doc['target']['sha256'], DIGEST)
        self.assertEqual(self.census.TARGET_SHA256, DIGEST)
        for w in self.doc['windows']:
            self.assertTrue(w['id'].startswith(PREFIX))
            self.assertEqual(w['component'], 'vaults')
            self.assertEqual(w['target'], 'node115')
            self.assertNotIn('dependency', w)
            self.assertEqual(w['source_kind'], 'first-party clean-room rebuild')

    def test_no_overlap_with_registry_or_self(self):
        reg = byte_progress.load_registry(ROOT)['windows']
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
        manifest = (PACKET / 'MANIFEST.sha256').read_text(encoding='utf-8').splitlines()
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-vaults-identity-batch-7/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/ratio/Cargo.toml', 'harness/ratio/src/lib.rs', 'offline.log', 'windows.json'])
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

    def test_moved_literal_operand_fails(self):
        data, text, _ = self.census.load_target()
        w = self.doc['windows'][0]
        tb = bytearray(self.census.tbytes(data, text, w['start'], w['end']))
        rels = self.doc['relocations'][0]
        self.census.check_literals(data, w['start'], bytes(tb), rels)
        tb[rels[0]['offset']] ^= 0x08
        with self.assertRaises(ValueError):
            self.census.check_literals(data, w['start'], bytes(tb), rels)

    def test_shifted_fde_bounds_fail(self):
        doc = json.loads(json.dumps(self.doc))
        doc['windows'][0]['start'] += 1
        with self.assertRaises(ValueError):
            self.census.verify(doc=doc, bodies=self.bodies, quiet=True)

    def test_staged_byte_progress_load_coverage(self):
        components = json.loads((ROOT / 'research/components.json').read_text(encoding='utf-8'))['components']
        base = byte_progress.load_registry(ROOT)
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
        with tempfile.TemporaryDirectory(prefix='i3925-b7-stage-', dir=ROOT / 'work') as td:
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
