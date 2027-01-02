import hashlib
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from accessor_parents import (PACKET, SHA256, SIZE, STORE_BODIES, TARGET,
                              _fde_map, _rel_map, analyze, hx, body_map, enum_accessor_targets,
                              field_accessor_target, pair_sites,
                              relocations)


def payload(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


class AccessorParentsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not TARGET.exists() or TARGET.stat().st_size != SIZE:
            raise unittest.SkipTest('pinned node115 target is not '
                                    'materialised')
        cls.data = TARGET.read_bytes()
        if hashlib.sha256(cls.data).hexdigest() != SHA256:
            raise unittest.SkipTest('target digest is not the '
                                    'pinned node115 distribution')
        cls.retained = payload(PACKET / 'records.json')
        cls.payload = analyze(cls.data)

    def test_retained_records_match_binary(self):
        self.assertEqual(self.retained, self.payload)

    def test_error_layout_slots(self):
        offsets = [row['offset']
                   for row in self.payload['error_vtable_layout']]
        self.assertEqual(offsets, ['0x18', '0x20', '0x28', '0x30',
                                   '0x38', '0x40', '0x48', '0x50'])
        self.assertEqual(self.payload['description_text'],
                         'description() is deprecated; use Display')

    def test_enum_parents_are_two_error_types(self):
        parents = {p['vtable']: p
                   for p in self.payload['enum_parents']}
        self.assertEqual(sorted(parents),
                         ['0x63f9150', '0x63f9240', '0x640e648',
                          '0x644e7f8', '0x64c7438'])
        for base, size in (('0x63f9150', 32), ('0x64c7438', 32),
                           ('0x63f9240', 40), ('0x640e648', 40),
                           ('0x644e7f8', 40)):
            self.assertEqual(parents[base]['self_size'], size)
        self.assertTrue(parents['0x63f9150']['identity']
                        .startswith('openssl::ssl::Error'))
        self.assertTrue(parents['0x64c7438']['identity']
                        .startswith('openssl::ssl::Error'))
        for base in ('0x63f9240', '0x640e648', '0x644e7f8'):
            self.assertIn('native-tls', parents[base]['identity'])

    def test_enum_accessors_return_unit_local_copies(self):
        returns = {(p['vtable'], off): tuple(
                       p['slots'][off]['returns'][key]
                       for key in ('io_vtable', 'error_stack_vtable'))
                   for p in self.payload['enum_parents']
                   for off in ('0x30', '0x48')}
        std = ('0x63f8f58', '0x63f8fd0')
        base = ('0x644e600', '0x644e678')
        self.assertEqual(returns, {
            ('0x63f9150', '0x30'): std, ('0x63f9150', '0x48'): std,
            ('0x63f9240', '0x30'): std, ('0x63f9240', '0x48'): std,
            ('0x640e648', '0x30'): ('0x640e4e0', '0x640e558'),
            ('0x640e648', '0x48'): ('0x640d678', '0x640d6f0'),
            ('0x644e7f8', '0x30'): base, ('0x644e7f8', '0x48'): base,
            ('0x64c7438', '0x30'): ('0x64c74f0', '0x64c7568'),
            ('0x64c7438', '0x48'): ('0x64c7348', '0x64c73c0')})

    def test_type_id_constant_is_per_type(self):
        consts = {p['vtable']: p['slots']['0x38']['type_id_const']
                  for p in self.payload['enum_parents']}
        self.assertEqual(consts['0x63f9150'], consts['0x64c7438'])
        self.assertEqual(consts['0x63f9240'], consts['0x640e648'])
        self.assertEqual(consts['0x63f9240'], consts['0x644e7f8'])
        self.assertNotEqual(consts['0x63f9150'], consts['0x63f9240'])

    def test_error_stack_is_a_leaf_error(self):
        es = self.payload['error_stack_vtable']
        self.assertEqual(es['vtable'], '0x63f8fd0')
        self.assertEqual(es['self_size'], 24)
        self.assertEqual(es['slots']['0x30']['target'], '0x14c5840')
        self.assertEqual(es['slots']['0x48']['target'], '0x14c5840')
        self.assertEqual(es['identity'], 'openssl::error::ErrorStack')

    def test_field_parents_are_error_boxes(self):
        parents = {p['vtable']: p
                   for p in self.payload['field_parents']}
        self.assertEqual(sorted(parents),
                         ['0x63fa140', '0x6444b60', '0x64845c0',
                          '0x6494f80', '0x6496a80', '0x649e3f0'])
        groups = {b: p['groups'] for b, p in parents.items()}
        self.assertEqual(groups, {'0x6444b60': 8, '0x64845c0': 4,
                                  '0x6494f80': 2, '0x6496a80': 4,
                                  '0x649e3f0': 7, '0x63fa140': 15})
        for p in parents.values():
            acc = p['field_accessor']
            self.assertEqual(acc['field_offset'], '0x38')
            self.assertEqual(acc['body_bytes'], 12)
        # Each codegen unit returns its own copy of the io vtable.
        self.assertEqual(
            {b: p['field_accessor']['returns_vtable']
             for b, p in parents.items()},
            {'0x6444b60': '0x64445c0', '0x64845c0': '0x64842f0',
             '0x6494f80': '0x6494e90', '0x6496a80': '0x6496828',
             '0x649e3f0': '0x649e030', '0x63fa140': '0x63f8f58'})
        # The io group's box is never the parent itself.
        own = {x['vtable']: x['group']
               for x in self.payload['xref_evidence']}
        self.assertEqual(sorted(own), sorted(parents))
        for base, p in parents.items():
            acc = p['field_accessor']
            self.assertNotEqual(acc['group_pair_return_vtable'], base)
            self.assertNotEqual(acc['group'], own[base])

    def test_store_and_clone_census(self):
        stores = self.payload['store_bodies']
        clones = self.payload['clone_bodies']
        self.assertEqual(len(stores), 7)
        self.assertEqual(sum(len(s['sites']) for s in stores), 14)
        self.assertEqual(len(clones), 3)
        self.assertEqual(sum(len(s['sites']) for s in clones), 3)
        # The same sites and vtables as the shared-Debug census.
        census = payload(PACKET.parent / 'RE-005-node115-shared-debug-vtables'
                         / 'records.json')
        for kind, rows in (('store', stores), ('clone', clones)):
            self.assertEqual(
                sorted((r['io_vtable'], r['body'], site)
                       for r in rows for site in r['sites']),
                sorted((v['base'], ref['body'], ref['site'])
                       for v in census['vtables']
                       for ref in v['references']['rip']
                       if ref['kind'] == kind))
        for row in stores + clones:
            start = int(row['body'], 16)
            for site in row['sites']:
                self.assertIn(int(site, 16),
                              range(start, start + row['body_bytes']))
        big = {s['body']: s['body_bytes'] for s in stores}
        self.assertEqual(big['0x2e7db50'], 3229)

    def test_boundary_is_recorded(self):
        boundary = ' '.join(self.payload['boundary'])
        self.assertIn('payload type boxed behind each of the six '
                      'vtables is not named here', boundary)
        self.assertIn('not re-claimed', boundary)

    def test_moved_values_are_refused(self):
        rel, fdes = relocations(self.data), body_map(self.data)
        bset = {int(row['io_vtable'], 16)
                for key in ('store_bodies', 'clone_bodies')
                for row in self.payload[key]}
        good = STORE_BODIES[0x15E12A0]
        self.assertEqual(
            pair_sites(rel, self.data, fdes, bset, 0x15E12A0, good),
            ('0x63f8f58', ['0x15e1315', '0x15e1354']))
        for body, entry in (
                # outside the function; not the lea; another vtable copy
                (0x15E12A0, (0x63F8F58, good[1], [0x15E143F, 0x15E15DB])),
                (0x2E86150, (0x645B320, good[1], [0x2E86177, 0x2E861C5])),
                (0x15AEA00, (0x640E4E0, '49894718', [0x15AEA60]))):
            with self.subTest(body=hex(body)):
                with self.assertRaises(ValueError):
                    pair_sites(rel, self.data, fdes, bset, body, entry)
        self.assertEqual(
            field_accessor_target(self.data, 0x2A01800, 0x64445C0),
            0x64445C0)
        with self.assertRaises(ValueError):
            field_accessor_target(self.data, 0x2A01800, 0x63F8F58)
        with self.assertRaises(ValueError):
            enum_accessor_targets(self.data, 0x14CB1C0, 67)


class NativeWidthGuardTest(unittest.TestCase):
    def test_qword_bounds(self):
        u64 = 1 << 64
        # In-range controls, incl. signed-qword addend edges, the
        # RELATIVE plain-VA spelling, and an end at 2**64.
        self.assertEqual(
            _rel_map({'map': {0x1000: {'type': 1,
                                       'addend': -(1 << 63)}}}),
            {0x1000: {'type': 1, 'addend': -(1 << 63)}})
        self.assertEqual(
            _rel_map({'map': {0x1000: {'type': 8, 'addend': u64 - 1}}}),
            {0x1000: {'type': 8, 'addend': u64 - 1}})
        self.assertEqual(
            _fde_map({u64 - 8: {'start': u64 - 8, 'end': u64,
                                'bytes': 8}}),
            {u64 - 8: {'start': u64 - 8, 'end': u64, 'bytes': 8}})
        self.assertEqual(hx(u64 - 1), '0xffffffffffffffff')
        for bad in (
                lambda: _rel_map({'map': {u64: {'type': 1,
                                                'addend': 0}}}),
                lambda: _rel_map({'map': {0x1000: {'type': 1,
                                                   'addend': 1 << 63}}}),
                lambda: _rel_map({'map': {0x1000: {
                    'type': 1, 'addend': -(1 << 63) - 1}}}),
                lambda: _fde_map({u64: {'start': u64, 'end': u64 + 8,
                                        'bytes': 8}}),
                lambda: _fde_map({u64 - 8: {'start': u64 - 8,
                                            'end': u64 + 8,
                                            'bytes': 16}}),
                lambda: hx(u64)):
            with self.assertRaises(ValueError):
                bad()


if __name__ == '__main__':
    unittest.main()
