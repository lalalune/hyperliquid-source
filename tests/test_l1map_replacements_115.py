"""RE-001 #3906. Distinguish two equal object bodies by their actual uses in #115."""
import contextlib
import io
import json
from pathlib import Path
import runpy
import struct
import unittest

HERE = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-l1map-replacements'
V = runpy.run_path(str(HERE / 'verify.py'))


class MapReplacementTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with contextlib.redirect_stdout(io.StringIO()):
            cls.report = V['run']()
        cls.im = V['load_image']()
        cls.compiler = json.loads((HERE / 'compiler.json').read_bytes())
        cls.code = (HERE.parent / 'RE-001-node115-foundation-l1map-exchange/bodies.bin').read_bytes()

    def test_caller_edges_and_location_records(self):
        edges = self.report['caller']['edges']
        wanted = {0x55e38d5: 0x4dbe6b0, 0x55e3c28: 0x4dbe6b0,
                  0x55e4225: 0x4dbe7e0, 0x55e4857: 0x4dbe7e0,
                  0x55e42dc: 0x4ddd300, 0x55e481e: 0x4ddd300}
        self.assertEqual({r['instruction']: r['destination'] for r in edges
                          if r['destination'] in wanted.values()}, wanted)
        self.assertEqual(sorted(r['location']['line'] for r in edges if 'location' in r),
                         [66, 66, 110, 113, 127, 130])

    def test_changed_overflow_flag_map_choice_and_call_target(self):
        a = 0x55e3770
        for insn in (0x55e38aa, 0x55e4218 + 3, 0x55e4702 + 1, 0x55e483f + 2,
                     0x55e4846 + 2, 0x55e484d + 2, 0x55e4857 + 1):
            with self.subTest(site=hex(insn)):
                code = bytearray(V['read'](self.im, a, 4960))
                code[insn-a] ^= 1
                with self.assertRaisesRegex(ValueError, 'caller'):
                    V['caller'](self.im, code)

    def test_swapped_helpers_escape_the_mask_but_fail_binding(self):
        x, y = self.report['records']
        for here, other in ((x, y), (y, x)):
            a = here['start']
            template = self.compiler[here['mode']]['ordinary']
            for p, edge in zip((27, 117, 214), other['operands'][:3], strict=True):
                code = bytearray(V['read'](self.im, a, 289))
                struct.pack_into('<i', code, p, edge['address'] - a - p - 4)
                self.assertTrue(V['compare'](self.code, code, template['relocations'])['relocation_qualified'])
                with self.assertRaisesRegex(ValueError, 'child'):
                    V['replacement'](self.im, here['mode'], template, self.code, code)

    def test_bounds_sites_and_slot_are_distinct(self):
        for r in self.report['records']:
            self.assertEqual([(x['location']['line'], x['location']['column'])
                              for x in r['operands'] if 'location' in x], [(64, 17), (60, 13)])
            self.assertFalse(any(x.get('same_location') for x in r['operands']))
            a = r['start']
            for p, dest in ((242, 0x9171a3), (249, 0x649cbf0), (274, 0x649cc08), (285, 0x64df4a0)):
                code = bytearray(V['read'](self.im, a, 289))
                struct.pack_into('<i', code, p, dest - a - p - 4)
                with self.assertRaisesRegex(ValueError, 'bounds message|location at|expect_failed slot'):
                    V['replacement'](self.im, r['mode'], r, self.code, code)

    def test_different_second_level_destinations(self):
        helpers = {r['address']: r for r in self.report['helpers']}
        self.assertEqual(len(helpers), 25)
        for a, p, other in ((0x4dcdbd0, 202, 0x5b86cf0),
                            (0x51f10b0, 73, 0x4c57580), (0x57e9f40, 47, 0x64e5ee0)):
            code = bytearray(V['read'](self.im, a, helpers[a]['size']))
            struct.pack_into('<i', code, p, other - a - p - 4)
            field = dict(offset=p, kind=helpers[a]['destinations'][str(p)]['kind'])
            with self.assertRaisesRegex(ValueError, 'helper binding'):
                V['destinations'](self.im, {}, a, code, [field])

    def test_removal_rechecks_length_and_shares_unsigned_builder(self):
        a = 0x4ddd300
        edges = self.report['removal']['calls']
        self.assertEqual([e['destination'] for e in edges],
                         [0x51d6730, 0x57f47c0, 0x5b86cf0, 0x51db960, 0x580cf10, 0x63f0a50])
        for p in (0x42, 0x146 + 1, 0x260 + 1):
            raw = bytearray(V['read'](self.im, a, 613))
            raw[p] ^= 1
            with self.assertRaisesRegex(ValueError, 'removal'):
                V['removal'](self.im, raw)

    def test_different_tree_and_sort_extents_are_retained(self):
        helpers = {r['address']: r for r in self.report['helpers']}
        for a, p, size in ((0x5156680, '201', 2072), (0x5159b70, '201', 1632),
                           (0x5156680, '344', 276), (0x5159b70, '344', 268)):
            edge = helpers[a]['destinations'][p]
            self.assertEqual(helpers[edge.get('function', edge['address'])]['size'], size)
        self.assertEqual([a for a, r in helpers.items() if r['comparison']['raw_equal']], [0x57f47c0])

    def test_unwind_and_ordinary_code_corruption(self):
        for r in self.report['records']:
            a = r['start']
            template = dict(size=289, **r['frame'])
            f = r['unwind']
            self.assertEqual(f['placed_fde'], f['target_fde'])
            self.assertEqual(len(bytes.fromhex(f['target_fde'])), 56)
            frame = dict(entry=a, range=289, lsda=None, record_offset=f['fde_va'],
                         cie_record_offset=f['cie_va'], record_bytes_hex=f['target_fde'])
            cie = dict(augmentation='zR', record_bytes_hex=template['cie'])
            damaged = bytearray.fromhex(template['fde'])
            damaged[18] ^= 1
            with self.assertRaisesRegex(ValueError, 'CFI'):
                V['FRAMES']['check_frame']('replace', a, dict(template, fde=damaged.hex()), frame, cie, 0)
            target = bytearray(V['read'](self.im, a, 289))
            target[0xba] ^= 1
            with self.assertRaisesRegex(ValueError, 'code mismatch'):
                V['replacement'](self.im, r['mode'], r, self.code, target)

    def test_keep_profile_disagreements(self):
        for mode in ('signed', 'unsigned'):
            sizes = [(p['local_size'], p['node_size']) for p in self.report['thin'][mode]]
            self.assertEqual(sizes, [(284, 289), (995, 995), (263, 263), (270, 271), (750, 613)])
            self.assertEqual([row['size'] for row in self.compiler[mode]['ordinary']['relocations'][:3]],
                             [4706, 2717, 290])


if __name__ == '__main__':
    unittest.main()
