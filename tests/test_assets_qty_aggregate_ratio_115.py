"""RE-004 (#3908): node #115 quantity aggregate twin FDE matches (0x22f0280 and 0x5afb3b0, 490 B each)."""
import copy
import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-node115-qty-aggregate-ratio'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PREFIX = 'node115-re004-qtyagg-assets-'

sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402


def load_census():
    spec = importlib.util.spec_from_file_location('re004_qtyagg_census', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AssetsQtyAggregateRatioTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.census = load_census()
        cls.doc = json.loads((PACKET / 'windows.json').read_text(encoding='utf-8'))
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()

    def test_verifier_passes(self):
        n, total, raw = self.census.verify(quiet=True)
        self.assertEqual(n, 2)
        self.assertEqual(total, 980)
        self.assertEqual(raw, 931)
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
        reg = byte_progress.load_registry(ROOT)
        first, successor, refs = self.census.registered_windows(self.doc, reg)
        self.assertEqual(first, self.doc['windows'][0])
        self.assertEqual(successor['id'], 'node115-xcopy-5afb3b0')
        self.assertEqual(len(refs), 7)
        self.assertLessEqual(first['end'], successor['start'])
        for live, old in zip((first, successor), self.doc['windows'], strict=True):
            self.assertEqual((live['start'], live['end']), (old['start'], old['end']))
            self.assertEqual([w.get('prior_candidate', w) for w in reg['windows'] if w['target'] == 'node115'
                              and w['start'] < old['end'] and old['start'] < w['end']], [live])

        def reject(*windows):
            with self.assertRaises(ValueError):
                self.census.registered_windows(self.doc, dict(reg, windows=list(windows)))

        reject(first)
        reject(first, successor, successor)
        reject(first, successor, self.doc['windows'][1])
        reject(first, successor, dict(successor, id=PREFIX + 'other', start=successor['end'] - 1))
        reject(first, dict(successor, id='unrelated'))
        reject(first, dict(successor, dependency='other'))
        reject(first, dict(successor, start=successor['start'] + 1))
        reject(first, dict(successor, source=dict(successor['source'], offset=1)))
        wrong = copy.deepcopy(successor)
        wrong['relocations']['pointer'][1] += 1
        reject(first, wrong)

    def test_manifest_hashes_match(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-node115-qty-aggregate-ratio/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.py', 'compare.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/lib.rs', 'harness/l1/src/qa.rs', 'harness/l1/src/qtys/mod.rs', 'harness/qtys/Cargo.toml', 'harness/qtys/src/lib.rs', 'offline.log', 'windows.json'])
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
        self.assertEqual(len({w['source']['body_sha256'] for w in self.doc['windows']}), 1)
        self.assertEqual(got, [(0x22f0280, 0x22f046a, 7), (0x5afb3b0, 0x5afb59a, 7)])

    def test_shifted_fde_bounds_fail(self):
        doc = json.loads(json.dumps(self.doc))
        doc['windows'][0]['start'] += 1
        with self.assertRaises(ValueError):
            self.census.verify(doc=doc, bodies=self.bodies, quiet=True)

    def test_staged_byte_progress_load_coverage(self):
        components = json.loads((ROOT / 'research/components.json').read_text(encoding='utf-8'))['components']
        base = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding='utf-8'))
        # Validate all active owners before separately replaying the two original IDs.
        live = byte_progress.load_coverage(ROOT, 'research/byte-windows.json', components)
        by_id = {w['id']: w for w in live['windows']}
        original, retired = self.doc['windows']
        self.assertNotIn(retired['id'], by_id)
        published = [by_id[original['id']], by_id['node115-xcopy-5afb3b0']]
        self.assertIn([w['raw_equal_bytes'] for w in published], ([462, 469], [490, 490]))

        rel = PACKET.relative_to(ROOT).as_posix()
        paths = [f'{rel}/README.md', f'{rel}/bodies.bin', f'{rel}/windows.json', self.census.COPY_EVIDENCE]
        staged = dict(base, shards=[], windows=self.doc['windows'],
                      evidence_sha256={path: base['evidence_sha256'][path] for path in paths})
        with tempfile.TemporaryDirectory(prefix='re004-qtyagg-stage-', dir=ROOT / 'work') as td:
            reg_path = Path(td) / 'byte-windows.json'

            def replay():
                reg_path.write_text(json.dumps(staged), encoding='utf-8')
                return byte_progress.load_coverage(ROOT, reg_path.relative_to(ROOT).as_posix(), components)

            historical = replay()['windows']
            self.assertEqual([r['id'] for r in historical], [original['id'], retired['id']])
            for old, active in zip(historical, published, strict=True):
                self.assertTrue(old['relocation_qualified'] and active['relocation_qualified'])
                for key in ('start', 'end', 'target_body_sha256'):
                    self.assertEqual(old[key], active[key])
                self.assertGreaterEqual(active['raw_equal_bytes'], old['raw_equal_bytes'])
                self.assertEqual(old['non_relocation_difference_offsets'], [])
                self.assertEqual(active['non_relocation_difference_offsets'], [])
            shard = json.loads((ROOT / 'research/byte-windows/exact-copies.json').read_bytes())
            successor, = (w.get('prior_candidate', w) for w in shard['windows'] if w['id'] == self.census.COPY_ID)
            staged['windows'] = [original, retired, successor]
            with self.assertRaisesRegex(ValueError, 'Overlapping target windows'):
                replay()


if __name__ == '__main__':
    unittest.main()
