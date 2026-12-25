"""No-toolchain recheck of two RE-008 staking packets: committed bodies against #115, relocation targets, registry rows.

Packets: RE-008-node115-l1map-entry-global-layouts and RE-008-node115-lifecycle-btreemap-from-vecdeque.
Several target windows share one built body (twins of one layout). For every record this test re-decodes each
PC-relative (kind 4) field of the target body and checks it lands on the resolved_va recorded for that window,
so a shared body cannot stand for a window whose recorded callees differ from its own bytes.
"""
import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402

PACKETS = ['research/work-items/RE-008-node115-l1map-entry-global-layouts',
           'research/work-items/RE-008-node115-lifecycle-btreemap-from-vecdeque']
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def rows():
    for p in PACKETS:
        doc = json.loads((ROOT / p / 'records.json').read_text())
        for r in doc['records']:
            yield p, r


def source(p, r):
    blob = bytes.fromhex((ROOT / p / r['source']).read_text().strip())
    return blob[r['source_offset']:r['source_offset'] + r['end'] - r['start']]


def pc32_destinations(r, body):
    out = {}
    for x in r['resolved_relocations']:
        if x['kind'] == 4 and x['width'] == 4 and x['addend'] == -4:
            disp = struct.unpack_from('<i', body, x['offset'])[0]
            out[x['offset']] = r['start'] + x['offset'] + 4 + disp
    return out


@unittest.skipUnless(TARGET.exists(), 'node #115 binary not present')
class StakingGlobalEntry115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = TARGET.read_bytes()
        cls.records = list(rows())

    def target(self, r):
        return self.data[r['file_offset']:r['file_offset'] + r['end'] - r['start']]

    def test_target_digest(self):
        self.assertEqual(hashlib.sha256(self.data).hexdigest(), SHA)

    def test_counts(self):
        self.assertEqual(len(self.records), 47)
        self.assertEqual(sum(r['end'] - r['start'] for _, r in self.records), 36164 + 411)

    def test_bodies_match_outside_relocations(self):
        for p, r in self.records:
            body, tgt = source(p, r), self.target(r)
            self.assertEqual(hashlib.sha256(body).hexdigest(), r['source_body_sha256'], hex(r['start']))
            self.assertEqual(hashlib.sha256(tgt).hexdigest(), r['target_body_sha256'], hex(r['start']))
            res = byte_progress.compare(body, tgt, r['relocations'])
            self.assertTrue(res['relocation_qualified'], hex(r['start']))

    def test_relocation_targets_are_the_recorded_ones(self):
        checked = 0
        for p, r in self.records:
            want = {x['offset']: int(x['resolved_va'], 16) for x in r['resolved_relocations']}
            for off, dest in pc32_destinations(r, self.target(r)).items():
                self.assertEqual(dest, want[off], f"{r['start']:#x}+{off}")
                checked += 1
        self.assertGreater(checked, 200)

    def test_registry_rows_use_these_bodies(self):
        reg = byte_progress.load_registry(ROOT)
        by_start = {w['start']: w for w in reg['windows'] if w.get('target') == 'node115'}
        for p, r in self.records:
            w = by_start.get(r['start'])
            self.assertIsNotNone(w, hex(r['start']))
            self.assertEqual(w['end'], r['end'])
            self.assertEqual(w['target_body_sha256'], r['target_body_sha256'])
            orig = w
            while isinstance(orig.get('prior_candidate'), dict) and not orig['source']['path'].startswith(p + '/'):
                orig = orig['prior_candidate']
            self.assertTrue(orig['source']['path'].startswith(p + '/'), hex(r['start']))

    def test_corruption_controls(self):
        p, r = next((p, r) for p, r in self.records if r['source'] == 'source-g_u64_n72.hex')
        body, tgt = source(p, r), self.target(r)
        masked = {x['offset'] + i for x in r['relocations'] for i in range(x['width'])}
        i = next(i for i in range(len(body)) if i not in masked)
        flipped = body[:i] + bytes([body[i] ^ 1]) + body[i + 1:]
        self.assertFalse(byte_progress.compare(flipped, tgt, r['relocations'])['relocation_qualified'])
        twin = next(q for _, q in self.records if q['source'] == r['source'] and q['start'] != r['start'])
        mine = pc32_destinations(r, tgt)
        theirs = pc32_destinations(twin, self.target(twin))
        self.assertNotEqual(mine, theirs)
        want = {x['offset']: int(x['resolved_va'], 16) for x in twin['resolved_relocations']}
        self.assertTrue(any(want[o] != d for o, d in mine.items()))


if __name__ == '__main__':
    unittest.main()
