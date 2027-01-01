'''Offline checks for RE-015-node115-constants-cgu-reference-census (3909).'''

from __future__ import annotations

import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-015-node115-constants-cgu-reference-census'
NODE = ROOT / 'artifacts/node/115/hl-node'


def _verify():
    spec = importlib.util.spec_from_file_location('re015_cgu_census_verify', PACKET / 'verify.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@unittest.skipUnless(NODE.exists(), 'node 115 binary required')
class ConstantsCguReferenceCensus115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = _verify()
        cls.rec = json.loads((PACKET / 'records.json').read_text())
        cls.blob = (PACKET / 'ours-ref.bin').read_bytes()

    def test_committed_census_rechecks(self):
        s = self.v.check_committed()
        self.assertEqual(s['references_rechecked'], 475)
        self.assertEqual(s['fields'], 475)
        self.assertEqual((s['distinct_targets'], s['distinct_targets_ok']), (203, 203))
        self.assertEqual(s['cgu_windows'], 40)
        self.assertEqual(s['got_slots'], 38)
        self.assertEqual(s['rodata_pool_bytes_equal'], 384)
        self.assertEqual(len(s['got_function_targets_unequal_extent']), 5)
        self.assertEqual(s['got_function_targets_equal_unregistered'], ['0x64e2410'])
        self.assertTrue(s['static_config_ok'])

    def test_static_config_is_file_backed_lazylock(self):
        sc = self.rec['static_config']
        self.assertEqual((sc['node_va'], sc['size'], sc['node_section']), ('0x64f06c0', 88, '.data'))
        self.assertEqual(sc['node_relocs'], dict([('0', '0x17785f0')]))
        self.assertEqual((sc['raw_equal_bytes'], sc['reloc_bytes'], sc['raw_diffs']), (80, 8, []))

    def test_flipped_pool_byte_is_rejected(self):
        t = self.rec['targets']['0x459e48']
        bad = bytearray(self.blob)
        bad[t['blob_offset']] ^= 1
        with self.assertRaises(AssertionError):
            self.v.check_committed(self.rec, bytes(bad))

    def test_wrong_reference_target_is_rejected(self):
        rec = json.loads(json.dumps(self.rec, sort_keys=True))
        rec['references'][0]['node_target'] = hex(int(rec['references'][0]['node_target'], 16) + 8)
        with self.assertRaises(AssertionError):
            self.v.check_committed(rec, self.blob)

    def test_wrong_got_relocation_is_rejected(self):
        rec = json.loads(json.dumps(self.rec, sort_keys=True))
        rec['targets']['0x64df508']['node_reloc'][1] = 'memmove'
        with self.assertRaises(AssertionError):
            self.v.check_committed(rec, self.blob)

    def test_home_dir_window_is_relocation_qualified(self):
        import sys
        sys.path.insert(0, str(ROOT / 'tools'))
        import byte_progress
        w = json.loads((PACKET / 'windows.json').read_text())['records'][0]
        node = self.v.V.Img(NODE)
        src = self.blob[w['source_offset']: w['source_offset'] + w['end'] - w['start']]
        r = byte_progress.compare(src, node.read(w['start'], w['end'] - w['start']), w['relocations'])
        self.assertTrue(r['relocation_qualified'])
        self.assertEqual((w['start'], r['bytes'], r['raw_equal_bytes']), (0x5C9ABB0, 490, 447))


if __name__ == '__main__':
    unittest.main()
