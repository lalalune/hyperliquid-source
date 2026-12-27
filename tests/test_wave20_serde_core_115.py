"""Tests for RE-005-node115-wave20-serde-core-census (node #115, Wave 20)."""
import hashlib
import importlib.util
import csv
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-wave20-serde-core-census'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PREFIX = 'node115-w20-serde-core-'

sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402


def load_census():
    spec = importlib.util.spec_from_file_location('w20_serde_core_census', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestWave20SerdeCore115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_census()
        cls.doc = json.loads((PACKET / 'windows.json').read_text())
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()
        cls.target = (ROOT / 'artifacts/node/115/hl-node').read_bytes()

    def test_target_digest(self):
        self.assertEqual(hashlib.sha256(self.target).hexdigest(), TARGET_SHA256)
        self.assertEqual(self.doc['target']['sha256'], TARGET_SHA256)

    def test_verifier_passes(self):
        self.mod.verify(rebuild=False)

    def test_counts_and_prefix(self):
        ws, s = self.doc['windows'], self.doc['summary']
        self.assertGreater(len(ws), 0)
        self.assertEqual(len(ws), s['windows'])
        self.assertEqual(len(ws), len(self.doc['records']))
        self.assertEqual(sum(w['end'] - w['start'] for w in ws), s['bytes'])
        self.assertEqual(sum(r['raw_equal_bytes'] for r in self.doc['records']), s['raw_equal_bytes'])
        self.assertEqual(len({w['id'] for w in ws}), len(ws))
        for w in ws:
            self.assertTrue(w['id'].startswith(PREFIX))
            self.assertEqual(w['component'], 'foundation')
            self.assertEqual(w['dependency'], 'vendored-crates')
            self.assertEqual(w['target'], 'node115')
        self.assertEqual(hashlib.sha256(self.bodies).hexdigest(), s['bodies_bin_sha256'])

    def test_entries_match_registry_schema(self):
        reg = json.loads((ROOT / 'research/byte-windows.json').read_text())['windows']
        dep_keys = {k for e in reg if 'dependency' in e and 'prior_candidate' not in e
                    and 'comparison_mode' not in e and 'relocations' in e for k in [tuple(sorted(e))]}
        for w in self.doc['windows']:
            self.assertIn(tuple(sorted(w)), dep_keys)

    def test_no_overlap_with_registry_or_self(self):
        reg = json.loads((ROOT / 'research/byte-windows.json').read_text())['windows']
        # Pre-Wave-20 baseline; cross-packet overlap is owned by RE-001-node115-wave20-consolidation.
        iv = sorted((w['start'], w['end']) for w in reg if not w['id'].startswith('node115-w20-'))
        import bisect
        prev = -1
        for w in sorted(self.doc['windows'], key=lambda x: x['start']):
            self.assertGreaterEqual(w['start'], prev)
            prev = w['end']
            i = bisect.bisect_right(iv, (w['start'], float('inf')))
            self.assertFalse(i > 0 and iv[i - 1][1] > w['start'], w['id'])
            self.assertFalse(i < len(iv) and iv[i][0] < w['end'], w['id'])

    def test_corruption_controls_fail(self):
        text = next(s for s in self.mod.sections(self.target) if s['name'] == '.text')
        w, r = self.doc['windows'][0], self.doc['records'][0]
        body = bytearray(self.bodies[w['source']['offset']:w['source']['offset'] + w['end'] - w['start']])
        tgt = self.target[text['offset'] + w['start'] - text['address']:text['offset'] + w['end'] - text['address']]
        self.assertTrue(byte_progress.compare(bytes(body), tgt, r['relocations'])['relocation_qualified'])
        masked = {k for x in r['relocations'] for k in range(x['offset'], x['offset'] + 4)}
        flip = next(i for i in range(len(body)) if i not in masked)
        body[flip] ^= 0xff
        self.assertFalse(byte_progress.compare(bytes(body), tgt, r['relocations'])['relocation_qualified'])
        # dropping the relocation mask must also fail (masked fields are not raw-equal by accident)
        if any(x['kind'] == 4 for x in r['relocations']):
            good = self.bodies[w['source']['offset']:w['source']['offset'] + w['end'] - w['start']]
            self.assertFalse(byte_progress.compare(good, tgt, [])['relocation_qualified'])
        # shifted target extent (next byte) must fail
        shifted = self.target[text['offset'] + w['start'] + 1 - text['address']:
                              text['offset'] + w['end'] + 1 - text['address']]
        good = self.bodies[w['source']['offset']:w['source']['offset'] + w['end'] - w['start']]
        self.assertFalse(byte_progress.compare(good, shifted, r['relocations'])['relocation_qualified'])

    def test_counts_match_finalized_packet(self):
        s = self.doc['summary']
        self.assertEqual((s['windows'], s['bytes'], s['raw_equal_bytes'], s['unique_bodies']),
                         (352, 112286, 101894, 70))
        fam = {k: (v['windows'], v['bytes'], v['raw_equal_bytes']) for k, v in s['by_family'].items()}
        self.assertEqual(fam, {
            'SeqDeserializer::next_element_seed': (43, 6371, 5893),
            'TupleVisitor::visit_seq': (187, 67602, 62173),
            'VecVisitor::visit_seq': (12, 5493, 5099),
            'derive __Visitor::visit_seq': (110, 32820, 28729),
        })
        for w in self.doc['windows']:
            self.assertEqual(w['id'], f"{PREFIX}{w['start']:x}")

    @unittest.skipUnless((ROOT / 'work/index/node-115-fde.tsv').is_file(), 'make index output not present')
    def test_windows_are_exact_fde_table_extents(self):
        fde = {}
        with open(ROOT / 'work/index/node-115-fde.tsv') as fh:
            for row in csv.DictReader(fh, delimiter='\t'):
                if row['section'] == '.text':
                    fde[int(row['start_va'], 16)] = int(row['end_va'], 16)
        for w in self.doc['windows']:
            self.assertEqual(fde.get(w['start']), w['end'], w['id'])

    def test_relocation_pointers_resolve(self):
        for w in self.doc['windows']:
            self.assertEqual(w['relocations']['path'], f'research/work-items/{PACKET.name}/windows.json')
            node = self.doc
            for k in w['relocations']['pointer']:
                node = node[k]
            self.assertIsInstance(node, list)

    def _verify_corrupted(self, mutate):
        with tempfile.TemporaryDirectory() as tmp:
            dst = Path(tmp) / PACKET.name
            dst.mkdir()
            for f in ('windows.json', 'bodies.bin'):
                shutil.copy(PACKET / f, dst / f)
            doc = json.loads((dst / 'windows.json').read_text())
            mutate(doc)
            (dst / 'windows.json').write_text(json.dumps(doc))
            here = self.mod.HERE
            self.mod.HERE = dst
            try:
                with self.assertRaises(SystemExit):
                    self.mod.verify(rebuild=False)
            finally:
                self.mod.HERE = here

    def test_verifier_rejects_corrupted_packet(self):
        def raw_equal(doc):
            doc['records'][5]['raw_equal_bytes'] += 1

        def shift_extent(doc):
            doc['windows'][7]['end'] += 1
            doc['records'][7]['end'] += 1

        def drop_relocation(doc):
            doc['records'][3]['relocations'].pop()

        def foreign_prefix(doc):
            doc['windows'][0]['id'] = 'node115-w20-other-' + doc['windows'][0]['id'][len(PREFIX):]

        for mutate in (raw_equal, shift_extent, drop_relocation, foreign_prefix):
            with self.subTest(mutate.__name__):
                self._verify_corrupted(mutate)

    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'bodies.bin', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_sc/Cargo.toml', 'harness/bin_sc/src/main.rs', 'harness/lib_sc/Cargo.toml', 'harness/lib_sc/src/lib.rs', 'licenses.json', 'windows.json'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, rel = line.split(maxsplit=1)
            rel = rel.lstrip('*').strip()
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_harness_forbids_unsafe(self):
        for rel in ('harness/lib_sc/src/lib.rs', 'harness/bin_sc/src/main.rs'):
            src = (PACKET / rel).read_text()
            self.assertIn('#![forbid(unsafe_code)]', src)
            self.assertNotIn('unsafe ', src)


if __name__ == '__main__':
    unittest.main()
