"""RE-001 #3906. Node #115 scalar removal and demotion evidence."""
import contextlib
import io
import json
from pathlib import Path
import runpy
import struct
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / 'research/work-items/RE-001-node115-l1map-scalar-removal'
V = runpy.run_path(str(P / 'verify.py'))


class ScalarRemoval(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with contextlib.redirect_stdout(io.StringIO()):
            cls.report = V['run']()
        cls.im = V['load_image']()
        cls.compiler = json.loads((P / 'compiler.json').read_bytes())
        cls.body = (P / 'bodies.bin').read_bytes()[:613]

    def test_distinct_symbols_and_helper_pairs(self):
        x, y = self.report['records']
        self.assertEqual([x['start'], y['start']], [0x4ddd300, 0x4ddda90])
        self.assertNotEqual(x['symbol'], y['symbol'])
        self.assertEqual(x['source_body_sha256'], y['source_body_sha256'])
        self.assertNotEqual(x['target_body_sha256'], y['target_body_sha256'])
        self.assertEqual([(c['address'], d['address']) for c, d in zip(x['children'], y['children'])
                          if c['address'] != d['address']], [(0x51d6730, 0x51d6f00), (0x5b86cf0, 0x5ba66c0)])
        self.assertEqual(self.report['totals']['raw_equal_bytes'], 1188)
        self.assertEqual(self.report['totals']['equal_non_relocation_bytes'], 1178)
        self.assertEqual(sum(r['first'] is not None for r in self.report['cohort']), 33)

    def test_all_twelve_displacements_are_bound(self):
        for r in self.report['records']:
            a = r['start']
            for p in (36, 177, 327, 455, 557, 609):
                with self.subTest(a=hex(a), field=p):
                    code = bytearray(V['read'](self.im, a, 613))
                    code[p] ^= 1
                    self.assertTrue(V['compare'](self.body, code, r['relocations'])['relocation_qualified'])
                    with self.assertRaisesRegex(ValueError, 'wrong removal helper'):
                        V['edges'](a, self.body, code, r['relocations'])

    def test_swapping_equal_size_helpers_is_detected(self):
        first, second = self.report['records']
        for row, peer in ((first, second), (second, first)):
            a = row['start']
            for idx in (0, 2):
                p = row['relocations'][idx]['offset']
                code = bytearray(V['read'](self.im, a, 613))
                struct.pack_into('<i', code, p, peer['destinations'][idx] - a - p - 4)
                with self.assertRaisesRegex(ValueError, 'wrong removal helper'):
                    V['edges'](a, self.body, code, row['relocations'])

    def test_threshold_row_load_and_cleanup_remain_unmasked(self):
        for r in self.report['records']:
            a = r['start']
            for p in (0x42, 0xf3, 0x1d6, 0x246):
                code = bytearray(V['read'](self.im, a, 613))
                code[p] ^= 1
                with self.assertRaisesRegex(ValueError, 'code mismatch'):
                    V['edges'](a, self.body, code, r['relocations'])

    def test_compiler_field_metadata_is_checked(self):
        r = self.report['records'][0]
        for change in ({'offset': 35}, {'kind': 2}, {'addend': 0}, {'symbol': '_Unwind_Resume'}):
            fields = [dict(r['relocations'][0], **change), *r['relocations'][1:]]
            with self.assertRaisesRegex(ValueError, 'compiler call field'):
                V['edges'](r['start'], self.body, V['read'](self.im, r['start'], 613), fields)

    def test_other_profiles_and_iterator_disagreement_are_retained(self):
        for r in self.report['records']:
            self.assertEqual([p['size'] for p in r['profiles'].values()], [889, 613, 750])
            self.assertEqual([(c['address'], len(c['comparison']['non_relocation_difference_offsets']))
                              for c in r['children'] if not c['comparison']['relocation_qualified']],
                             [(0x51db960, 766)])
            bad = dict(self.compiler[r['layout']], **{'8': self.compiler[r['layout']]['16']})
            with self.assertRaisesRegex(ValueError, 'profile'):
                V['profiles'](bad)

    def test_tag_branch_map_adjustment_and_sibling_insert(self):
        base = 0x55a6f90
        for va in (0x55a7096, 0x55a711e, 0x55a712c, 0x55a7159, 0x55a717a,
                   0x55a7181, 0x55a7184, 0x55a7187, 0x55a7192):
            with self.subTest(va=hex(va)):
                code = bytearray(V['read'](self.im, base, 0x342))
                code[va-base] ^= 1
                with self.assertRaisesRegex(ValueError, 'update'):
                    V['peer_caller'](self.im, code)

    def test_unsigned_quotient_bounds(self):
        data = self.report['callers']['update']
        self.assertEqual(data['excess'], 432)
        for key in [0, 9999, 10000, 10001, 2**63, 2**64 - 1]:
            self.assertEqual((key * data['multiplier']) >> 75, key // 10000)

    def test_frame_and_cleanup_corruption(self):
        u = V['U']
        eh, base = u['section'](self.im, '.eh_frame')
        cies, fdes = u['walk_eh_frame'](eh, base)
        slot = u['personality_slot'](self.im)
        for mode, addr in V['LAYOUTS'].items():
            f, = [r for r in fdes if r['entry'] == addr]
            cie = cies[f['cie_record_offset']]
            for field, idx in [('lsda', 13), ('fde', 25), ('cie', -1)]:
                row = self.compiler[mode]['8'].copy()
                data = bytearray.fromhex(row[field])
                data[idx] ^= 1
                row[field] = data.hex()
                with self.assertRaisesRegex(ValueError, 'LSDA|FDE|CIE'):
                    V['unwind'](self.im, row, f, cie, base, slot)

    def test_registered_source_slices_and_pins(self):
        db = json.loads((ROOT / 'research/byte-windows.json').read_bytes())
        shard = json.loads((ROOT / 'research/byte-windows/fp-foundation.json').read_bytes())
        for name in ('bodies.bin', 'records.json'):
            path = P / name
            self.assertEqual(db['evidence_sha256'][str(path.relative_to(ROOT))], V['digest'](path.read_bytes()))
        for i, r in enumerate(self.report['records']):
            w, = [w for w in shard['windows'] if w['start'] == r['start']]
            self.assertEqual((w['end'], w['target_body_sha256']), (r['end'], r['target_body_sha256']))
            rec_rel = str((P / 'records.json').relative_to(ROOT))
            orig = w
            while isinstance(orig, dict) and orig.get('evidence') != rec_rel and 'prior_candidate' in orig:
                orig = orig['prior_candidate']
                self.assertEqual((orig['start'], orig['end'], orig['target_body_sha256']),
                                 (w['start'], w['end'], w['target_body_sha256']))
            source = orig['source']
            self.assertEqual(orig['relocations']['pointer'], ['records', i, 'relocations'])
            self.assertEqual(orig['relocations']['path'], rec_rel)
            self.assertEqual((source['offset'], source['length']), (613 * i, 613))
            code = (ROOT / source['path']).read_bytes()[613*i:613*(i+1)]
            self.assertEqual(source['body_sha256'], V['digest'](code))
            self.assertEqual(code, bytes.fromhex(self.compiler[r['layout']]['8']['code']))

    def test_checkout_replay_preserves_aliases_and_every_code_byte(self):
        text = (P / 'compiler.json').read_text()
        old, other = (self.compiler[m]['8']['symbol'][-17:-1] for m in ('scalar', 'peer'))
        new = 'ab12' * 4
        fresh = json.loads(text.replace(old, new))
        self.assertEqual(V['check_symbols'](fresh, self.compiler), {old: new})
        for changed in (text.replace(old, other), text.replace(old, new, 1)):
            with self.assertRaisesRegex(ValueError, 'non-bijective'):
                V['check_symbols'](json.loads(changed), self.compiler)
        child = fresh['peer']['8']['children'][3]
        child['code'] = 'ff' + child['code'][2:]
        with self.assertRaisesRegex(ValueError, 'compiler export'):
            V['check_symbols'](fresh, self.compiler)

    def test_search_section_requires_two_local_full_body_aliases(self):
        ref = self.compiler['scalar']['8']['children'][1]
        called = ref['symbol']
        alternate = ref['section'].removeprefix('.text.')
        code = bytes.fromhex(ref['code'])
        direct = dict(ref, section='.text.' + called)

        def owner(alias=alternate, body=code, sec=direct['section'], offset=0):
            return SimpleNamespace(symbols=[(called, direct['section'], 0), (alias, sec, offset)],
                                   functions={called: (code, []), alias: (body, [])})

        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(V['search_section'](owner(), direct, ref), ref['section'])
            self.assertEqual(V['search_section'](owner(), direct, direct), direct['section'])
        # The usual compiler comparison alone must continue rejecting a collapsed name.
        collapsed = json.loads(json.dumps(self.compiler))
        collapsed['scalar']['8']['children'][1] = direct
        with self.assertRaisesRegex(ValueError, 'non-bijective'):
            V['check_symbols'](collapsed, self.compiler)
        for obj in (owner(alias=called), owner(alias=alternate[:-2] + 'zE'),
                    owner(alias=alternate.replace('binary_search_by', 'binary_search_at')),
                    owner(body=code[:-1]), owner(sec=ref['section']), owner(offset=1)):
            with self.assertRaisesRegex(ValueError, 'unproven search aliases'):
                V['search_section'](obj, direct, ref)

    def test_checkout_replay_keeps_child_roles_and_tree_hashes(self):
        text = (P / 'compiler.json').read_text()
        tree = self.compiler['scalar']['8']['children'][0]['symbol']
        for variant in (text.replace('10dying_next', '10other_next'),
                        text.replace(tree, tree[:-17] + 'a' * 16 + 'E')):
            with self.assertRaisesRegex(ValueError, 'compiler export'):
                V['check_symbols'](json.loads(variant), self.compiler)
