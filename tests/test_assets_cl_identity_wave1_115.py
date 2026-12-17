"""RE-004 assets identity wave 1: node #115 complete-FDE byte matches (perp name lookup, px grid, queue table)."""
import bisect
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-node115-assets-cl-identity-wave1'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PREFIX = 'node115-cl-assets-w1-'
EXPECTED = {0x25da0b0: (0x25da1fa, None), 0x3dafb40: (0x3dafc91, 'rust-alloc'), 0x421a8b0: (0x421a9cc, None)}


def load_census():
    spec = importlib.util.spec_from_file_location('cl_assets_w1_census', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AssetsIdentityWave1(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.census = load_census()
        cls.doc = json.loads((PACKET / 'windows.json').read_text())
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()

    def test_verifier_passes(self):
        n, total, raw = self.census.verify(quiet=True)
        self.assertEqual((n, total, raw), (3, 951, 859))
        self.assertEqual(n, self.doc['summary']['windows'])
        self.assertEqual(total, self.doc['summary']['bytes'])
        self.assertEqual(raw, self.doc['summary']['raw_equal_bytes'])

    def test_digest_component_and_attribution(self):
        self.assertEqual(self.doc['target']['sha256'], DIGEST)
        self.assertEqual(self.census.TARGET_SHA256, DIGEST)
        seen = {}
        for w in self.doc['windows']:
            self.assertTrue(w['id'].startswith(PREFIX))
            self.assertEqual(w['target'], 'node115')
            self.assertEqual(w['component'], 'assets')
            seen[w['start']] = (w['end'], w.get('dependency'))
            if 'dependency' in w:
                self.assertEqual(w['source_kind'], 'sysroot-crate rebuild')
            else:
                self.assertEqual(w['source_kind'], 'first-party rebuild')
        self.assertEqual(seen, EXPECTED)

    def test_registered_windows_match_packet(self):
        reg = json.loads((ROOT / 'research/byte-windows.json').read_text())
        mine = [w for w in reg['windows'] if w['id'].startswith(PREFIX)]
        self.assertEqual(mine, self.doc['windows'])
        for name in ('windows.json', 'README.md', 'bodies.bin'):
            rel = f'research/work-items/{PACKET.name}/{name}'
            self.assertEqual(reg['evidence_sha256'][rel], self.census.sha((PACKET / name).read_bytes()))

    def test_no_overlap_with_other_windows(self):
        reg = json.loads((ROOT / 'research/byte-windows.json').read_text())['windows']
        occ = sorted((w['start'], w['end']) for w in reg if w.get('target') == 'node115'
                     and not w['id'].startswith(PREFIX))
        prev = -1
        for w in self.doc['windows']:
            s, e = w['start'], w['end']
            self.assertGreaterEqual(s, prev)
            prev = e
            i = bisect.bisect_right(occ, (s, float('inf')))
            self.assertFalse(i > 0 and occ[i - 1][1] > s, w['id'])
            self.assertFalse(i < len(occ) and occ[i][0] < e, w['id'])

    def test_corrupted_body_fails(self):
        for n, w in enumerate(self.doc['windows']):
            rels = self.doc['relocations'][n]
            masked = {k for r in rels for k in range(r['offset'], r['offset'] + 4)}
            off = next(k for k in range(w['end'] - w['start']) if k not in masked)
            bad = bytearray(self.bodies)
            bad[w['source']['offset'] + off] ^= 0xff
            doc = json.loads(json.dumps(self.doc))
            doc['summary']['bodies_bin_sha256'] = self.census.sha(bytes(bad))
            x = doc['windows'][n]
            x['source']['body_sha256'] = self.census.sha(
                bytes(bad[x['source']['offset']:x['source']['offset'] + x['end'] - x['start']]))
            with self.assertRaises(ValueError):
                self.census.verify(doc=doc, bodies=bytes(bad), quiet=True)

    def test_shifted_window_fails(self):
        for n in range(len(self.doc['windows'])):
            for delta in (1, -1):
                doc = json.loads(json.dumps(self.doc))
                doc['windows'][n]['start'] += delta
                with self.assertRaises(ValueError):
                    self.census.verify(doc=doc, bodies=self.bodies, quiet=True)

    def test_wrong_target_digest_fails(self):
        doc = json.loads(json.dumps(self.doc))
        doc['windows'][0]['target_body_sha256'] = '0' * 64
        with self.assertRaises(ValueError):
            self.census.verify(doc=doc, bodies=self.bodies, quiet=True)


if __name__ == '__main__':
    unittest.main()
