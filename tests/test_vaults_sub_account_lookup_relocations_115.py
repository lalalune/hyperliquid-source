"""RE-001-i3925-sub-account-lookup-relocations: replay and controls (issue #3925)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import vaults_registry_i3925 as vreg  # noqa: E402
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-i3925-sub-account-lookup-relocations'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress as bp  # noqa: E402


def _load():
    spec = importlib.util.spec_from_file_location('sub_account_lookup_reloc', PACKET / 'rebuild.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class SubAccountLookupRelocationsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = _load()
        cls.placed, cls.comp = cls.mod.run(ROOT / 'research/byte-windows.json')
        cls.img = cls.mod.Image(cls.mod.BIN.read_bytes())

    def test_artifacts_reproduce(self):
        self.assertEqual((PACKET / 'placed.bin').read_bytes(), self.placed)
        blob = (json.dumps(self.comp, indent=2) + '\n').encode()
        self.assertEqual((PACKET / 'comparison.json').read_bytes(), blob)

    def test_bindings(self):
        self.assertEqual(self.comp['bindings'], {
            'indexmap_hash': '0x4717440', 'indexmap_core_get_index_of': '0x3ed25b0',
            'got_panic_bounds_check': '0x64df620', 'location': '0x6493b30'})
        ev = self.comp['held_out_evidence']
        self.assertEqual(ev['hash_pairing']['preceding_call_targets'], {'0x4717440': 325})
        self.assertEqual(ev['location']['span_containing_caller'], ['0x6493b30'])
        self.assertEqual(len(ev['location']['candidates']), 5)

    def test_windows_raw_equal_and_registered(self):
        reg = vreg.load()
        by = {w['id']: w for w in reg['windows']}
        for r in self.comp['records']:
            w = by[r['id']]
            self.assertIsNone(w['relocations'])
            self.assertEqual(w['source']['body_sha256'], r['source_body_sha256'])
            self.assertEqual(w['prior_candidate']['source']['body_sha256'], r['prior_source_body_sha256'])
            src = self.placed[r['source_offset']:r['source_offset'] + r['bytes']]
            tgt = self.img.body(r['start'], r['end'])
            self.assertTrue(bp.compare(src, tgt, [])['raw_equal'])
            self.assertEqual(hashlib.sha256(src).hexdigest(), r['source_body_sha256'])

    def test_controls(self):
        for r in self.comp['records']:
            c = r['controls']
            self.assertTrue(c['plus8_shift_fails'])
            self.assertTrue(c['zeroing_recovers_unlinked'])
            self.assertEqual(c['alternative_destinations_failed'], c['alternative_destinations_tested'])
            self.assertGreater(c['alternative_destinations_tested'], 0)
            self.assertEqual(c['one_bit_flips_failed'], c['one_bit_flips_tested'])

    def test_corrupt_placed_field_rejected(self):
        r = self.comp['records'][0]
        src = bytearray(self.placed[r['source_offset']:r['source_offset'] + r['bytes']])
        src[r['placed_relocations'][0]['offset'] + 1] ^= 0x80
        self.assertFalse(bp.compare(bytes(src), self.img.body(r['start'], r['end']), [])['raw_equal'])


if __name__ == '__main__':
    unittest.main()
