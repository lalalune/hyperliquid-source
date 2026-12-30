"""RE-012 Wave-20 fp-base-node-forks census (node #115 base/src/l1_map Entry/L1Map byte matches)."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research' / 'work-items' / 'RE-012-node115-wave20-fp-base-node-forks-census'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PREFIX = 'node115-w20-fp-base-node-forks-'
EXPECTED_WINDOWS = 57
EXPECTED_BYTES = 19226

sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402


def load_census():
    spec = importlib.util.spec_from_file_location('re012_w20_census', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Wave20FpBaseNodeForksTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.census = load_census()
        cls.result = cls.census.verify(rebuild=False)
        cls.doc = json.loads((PACKET / 'windows.json').read_text())
        cls.blob = (PACKET / 'bodies.bin').read_bytes()
        cls.data = (ROOT / 'artifacts' / 'node' / '115' / 'hl-node').read_bytes()
        cls.text = next(s for s in cls.census.sections(cls.data) if s['name'] == '.text')

    def target(self, s, e):
        t = self.text
        return self.data[t['offset'] + s - t['address']:t['offset'] + e - t['address']]

    def test_verifier_counts(self):
        self.assertEqual(self.result['windows'], EXPECTED_WINDOWS)
        self.assertEqual(self.result['bytes'], EXPECTED_BYTES)
        self.assertEqual(self.doc['summary']['non_relocation_differences'], 0)

    def test_target_digest(self):
        self.assertEqual(hashlib.sha256(self.data).hexdigest(), TARGET_SHA256)
        self.assertEqual(self.doc['target']['sha256'], TARGET_SHA256)

    def test_prefix_schema_and_attribution(self):
        keys = ['id', 'label', 'component', 'target', 'start', 'end', 'target_body_sha256', 'source',
                'source_kind', 'boundary_basis', 'evidence', 'relocations']
        for w in self.doc['windows']:
            self.assertEqual(list(w), keys)
            self.assertTrue(w['id'].startswith(PREFIX))
            self.assertEqual(w['component'], 'foundation')
            self.assertNotIn('dependency', w)
            self.assertEqual(w['source_kind'], 'first-party clean-room rebuild')
        for r in self.doc['records']:
            self.assertTrue(all(p.startswith('base/src/l1_map/entry.rs:') for p in r['location_proof']))

    def test_no_overlap_with_registry_or_each_other(self):
        reg = json.loads((ROOT / 'research' / 'byte-windows.json').read_text())
        # Pre-Wave-20 baseline; cross-packet overlap is owned by RE-001-node115-wave20-consolidation.
        occ = sorted((w['start'], w['end']) for w in reg['windows'] if w.get('target') == 'node115'
                     and not w['id'].startswith('node115-w20-'))
        import bisect
        starts = [a for a, _ in occ]
        mine = sorted((w['start'], w['end']) for w in self.doc['windows'])
        for s, e in mine:
            i = bisect.bisect_left(starts, e)
            for a, b in occ[max(0, i - 64):i]:
                self.assertFalse(a < e and s < b, f'{s:#x} overlaps registry {a:#x}')
        for (a, b), (c, d) in zip(mine, mine[1:]):
            self.assertLessEqual(b, c)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-wave20-fp-base-node-forks-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/lib.rs', 'licenses.json', 'windows.json'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name.strip()).read_bytes()).hexdigest(), digest, name)

    def test_corruption_controls(self):
        """A flipped non-relocation byte, a shifted extent and a wrong body must all fail compare()."""
        for w, r in list(zip(self.doc['windows'], self.doc['records']))[:12]:
            s, e = w['start'], w['end']
            src = w['source']
            body = bytearray(self.blob[src['offset']:src['offset'] + e - s])
            tgt = self.target(s, e)
            self.assertTrue(compare(bytes(body), tgt, r['relocations'])['relocation_qualified'])
            masked = set()
            for rel in r['relocations']:
                masked |= set(range(rel['offset'], rel['offset'] + 4))
            pos = next(i for i in range(len(body)) if i not in masked)
            body[pos] ^= 0xff
            self.assertFalse(compare(bytes(body), tgt, r['relocations'])['relocation_qualified'])
            # boundary control: the same body against the extent shifted by one byte must not qualify
            shifted = self.target(s + 1, e + 1)
            self.assertFalse(compare(bytes(self.blob[src['offset']:src['offset'] + e - s]), shifted,
                                     r['relocations'])['relocation_qualified'])

    def test_cross_body_control(self):
        """A different same-size compiled body never qualifies for another window's FDE."""
        recs = self.doc['records']
        sizes = {}
        for w, r in zip(self.doc['windows'], recs):
            sizes.setdefault(w['end'] - w['start'], []).append((w, r))
        checked = 0
        for size, rows in sizes.items():
            others = [x for x in self.doc['windows'] if x['end'] - x['start'] == size
                      and x['source']['body_sha256'] != rows[0][0]['source']['body_sha256']]
            for o in others[:1]:
                w, r = rows[0]
                body = self.blob[o['source']['offset']:o['source']['offset'] + size]
                res = compare(body, self.target(w['start'], w['end']), r['relocations'])
                self.assertFalse(res['relocation_qualified'])
                checked += 1
        self.assertGreaterEqual(checked, 1)


if __name__ == '__main__':
    unittest.main()
