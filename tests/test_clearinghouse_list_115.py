"""Node #115 Locus cls clearinghouse lookup and ctr flag. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import clearinghouse_list_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-clearinghouse-list-115/evidence.json'


class ClearinghouseListTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_locations(self):
        locs = self.result['locations']
        self.assertEqual(locs['0x648b990']['line'], 11)
        self.assertEqual(locs['0x648b990']['col'], 29)
        self.assertEqual(locs['0x648b990']['lea_refs'], 404)
        self.assertEqual(locs['0x648b9a8']['lea_refs'], 152)
        self.assertEqual(locs['0x64768a8']['file'], 'l1/src/perp_meta.rs')
        self.assertFalse(self.result['gates_changed'])

    def test_callers(self):
        callers = self.result['callers']
        self.assertEqual(len(callers['0x5582180']), 4)
        self.assertEqual(len(callers['0x55817e0']), 4)
        self.assertEqual(len(callers['0x558b730']), 2)
        self.assertEqual(len(callers['0x5588d90']), 19)
        self.assertTrue(all(type(pair) is list
                            for pairs in callers.values() for pair in pairs))

    def test_committed_packet_matches(self):
        self.assertEqual(packet.render(self.result), PACKET.read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(packet.main(['--out', tmp, '--check']), 0)

    def _patch(self, va, new):
        sec = next(s for s in sections(self.data)
                   if s['type'] != 8 and s['address'] <= va < s['address'] + s['size'])
        off = sec['offset'] + va - sec['address']
        broken = bytearray(self.data)
        broken[off:off + len(new)] = new
        return bytes(broken)

    def _rejects(self, data):
        with self.assertRaises(ValueError):
            packet.bind(data, self.fdes)

    def test_divisor_rejected(self):
        # magic constant low byte 0x4b -> 0x4c
        self._rejects(self._patch(0x57c9fb6, b'\x4c'))

    def test_shift_rejected(self):
        # shr r12, 11 -> 12
        self._rejects(self._patch(0x57c9fca, b'\x0c'))

    def test_element_size_rejected(self):
        # imul r14, r12, 0x510 -> 0x518
        self._rejects(self._patch(0x57ca003, b'\x18'))

    def test_error_tag_rejected(self):
        # mov word [rsp+0x30], 0x156 -> 0x157
        self._rejects(self._patch(0x57ca4b8, b'\x57'))

    def test_location_line_rejected(self):
        # clearinghouses.rs 11:29 -> 12:29
        self._rejects(self._patch(0x648b990 + 16, b'\x0c'))

    def test_flag_set_rejected(self):
        # mov al, 1 -> mov al, 0
        self._rejects(self._patch(0x5583121, b'\x00'))

    def test_ctr_offset_rejected(self):
        # mov [r13+0xab0], rax -> +0xab8
        self._rejects(self._patch(0x558328b, b'\xb8'))

    def test_flag_call_rejected(self):
        # call 0x55817e0 retargeted by one byte
        self._rejects(self._patch(0x5583118, b'\xc5'))



class ExactTypeControls(unittest.TestCase):
    def test_exact_operands(self):
        class Va(int):
            pass
        class Keys(list):
            pass
        class Text(str):
            pass
        class Got(tuple):
            pass
        class Map(dict):
            pass
        class Blob(bytes):
            pass
        class Real(float):
            pass
        class Frozen(frozenset):
            pass
        data = packet.TARGET.read_bytes()
        self.assertIsNone(packet.fixed(data, 0x57c9fb0, '488b5e38'))
        self.assertEqual(packet.rip_target(data, 0x57ca4c7, bytes.fromhex('4c8d05'), 7), 0x648b990)
        rel = packet.relative_relocations(data)
        self.assertEqual(packet.location(data, rel, 0x648b990), packet.LOCATIONS[0x648b990])
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        for fn, args in ((packet.fixed, (Blob(b'\x90'), 0, '90')),
                         (packet.fixed, (bytearray(b'\x90'), 0, '90')),
                         (packet.fixed, (b'\x90', True, '90')),
                         (packet.fixed, (b'\x90', Va(0), '90')),
                         (packet.fixed, (b'\x90', 0, Text('90'))),
                         (packet.rip_target, (Blob(b'\x48\x8d\x05\x00\x00\x00\x00'), 0, b'\x48\x8d\x05', 7)),
                         (packet.rip_target, (b'\x48\x8d\x05\x00\x00\x00\x00', Va(0), b'\x48\x8d\x05', 7)),
                         (packet.rip_target, (b'\x48\x8d\x05\x00\x00\x00\x00', 0, Blob(b'\x48\x8d\x05'), 7)),
                         (packet.rip_target, (b'\x48\x8d\x05\x00\x00\x00\x00', 0, b'\x48\x8d\x05', True)),
                         (packet.location, (Blob(b'x'), {0: 100}, 0)),
                         (packet.location, (b'x', Map({0: 100}), 0)),
                         (packet.location, (b'x', {0: 100}, Va(0))),
                         (packet.lea_census, (Blob(b'x'), 7)),
                         (packet.lea_census, (b'x', True)),
                         (packet.bind, (Blob(b'x'), [])),
                         (packet.render, (Map({'a': 1}),))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)

    def test_render_exact_evidence_values(self):
        class Va(int):
            pass
        class Keys(list):
            pass
        class Text(str):
            pass
        class Map(dict):
            pass
        self.assertEqual(
            packet.render({'a': [1, 'x', True, None, {'b': 2}]}),
            b'{\n  "a": [\n    1,\n    "x",\n    true,\n'
            b'    null,\n    {\n      "b": 2\n    }\n  ]\n}\n')
        for bad in ({'a': (1, 2)}, {1: 'a'}, {'a': float('nan')},
                    {'a': 1.5}, {'a': b'x'}, {'a': [Va(1)]},
                    {'a': Text('x')}, {'a': Map({'b': 1})},
                    {'a': Keys([1])}):
            with self.assertRaisesRegex(ValueError, 'render requires exact'):
                packet.render(bad)
        cyclic_dict = {}
        cyclic_dict['self'] = cyclic_dict
        cyclic_list = []
        cyclic_list.append(cyclic_list)
        for bad in ({'a': cyclic_dict}, {'a': cyclic_list},
                    {'a': '\ud800'}, {'\udfff': 1}):
            with self.assertRaisesRegex(ValueError, 'render requires exact'):
                packet.render(bad)
        shared = {'b': 2}
        self.assertEqual(
            packet.render({'a': shared, 'c': [shared]}),
            b'{\n  "a": {\n    "b": 2\n  },\n'
            b'  "c": [\n    {\n      "b": 2\n    }\n  ]\n}\n')



class ExactTypeControls_pr13386(unittest.TestCase):
    def test_exact_operands(self):
        class Va(int):
            pass
        class Keys(list):
            pass
        class Text(str):
            pass
        class Got(tuple):
            pass
        class Map(dict):
            pass
        class Blob(bytes):
            pass
        class Real(float):
            pass
        class Frozen(frozenset):
            pass
        data = packet.TARGET.read_bytes()
        self.assertIsNone(packet.fixed(data, 0x57c9fb0, '488b5e38'))
        self.assertEqual(packet.rip_target(data, 0x57ca4c7, bytes.fromhex('4c8d05'), 7), 0x648b990)
        rel = packet.relative_relocations(data)
        self.assertEqual(packet.location(data, rel, 0x648b990), packet.LOCATIONS[0x648b990])
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        for fn, args in ((packet.fixed, (Blob(b'\x90'), 0, '90')),
                         (packet.fixed, (bytearray(b'\x90'), 0, '90')),
                         (packet.fixed, (b'\x90', True, '90')),
                         (packet.fixed, (b'\x90', Va(0), '90')),
                         (packet.fixed, (b'\x90', 0, Text('90'))),
                         (packet.rip_target, (Blob(b'\x48\x8d\x05\x00\x00\x00\x00'), 0, b'\x48\x8d\x05', 7)),
                         (packet.rip_target, (b'\x48\x8d\x05\x00\x00\x00\x00', Va(0), b'\x48\x8d\x05', 7)),
                         (packet.rip_target, (b'\x48\x8d\x05\x00\x00\x00\x00', 0, Blob(b'\x48\x8d\x05'), 7)),
                         (packet.rip_target, (b'\x48\x8d\x05\x00\x00\x00\x00', 0, b'\x48\x8d\x05', True)),
                         (packet.location, (Blob(b'x'), {0: 100}, 0)),
                         (packet.location, (b'x', Map({0: 100}), 0)),
                         (packet.location, (b'x', {0: 100}, Va(0))),
                         (packet.lea_census, (Blob(b'x'), 7)),
                         (packet.lea_census, (b'x', True)),
                         (packet.bind, (Blob(b'x'), [])),
                         (packet.render, (Map({'a': 1}),))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)


class BindFrameEntryExactTypeControls(unittest.TestCase):
    def test_bind_fdes_entries_exact(self):
        class EntryDict(dict):
            pass
        class FdesList(list):
            pass
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        for fdes in (FdesList([{'start': 0, 'end': 16}]),
                     [EntryDict(start=0, end=16)],
                     [{'start': True, 'end': 16}],
                     [{'start': 0, 'end': True}]):
            with self.assertRaisesRegex(ValueError, 'exact'):
                packet.bind(bytes(64), fdes)


class ClearinghouseListPinnedConstants0345Test(unittest.TestCase):
    def test_pinned_constants_refused_0345(self):
        # FIXED={} skipped the asset-id division,
        # 0x510 element stride and ctr-flag operand
        # checks, REFERENCES/LOCATIONS/CALLEES emptied
        # skipped the panic references, Location records
        # and caller census, and a rewritten digest was
        # spelled as this binding.
        names = ('RELATIVE', 'TARGET', 'PACKET', 'SHA256', 'LOCATIONS', 'UNWRAP_MSG', 'FIXED', 'REFERENCES', 'CALLEES')
        saved = {name: getattr(packet, name) for name in names}
        try:
            for field in names:
                setattr(packet, field, 0)
                with self.assertRaisesRegex(
                        ValueError, 'not the pinned value'):
                    packet.bind(b'', [])
                setattr(packet, field, saved[field])
            del packet.RELATIVE
            with self.assertRaisesRegex(
                    ValueError, 'not the pinned value'):
                packet.bind(b'', [])
        finally:
            for name, value in saved.items():
                setattr(packet, name, value)
        self.assertEqual(packet.render({'a': 'x'}),
                         b'{\n  "a": "x"\n}\n')


if __name__ == '__main__':
    unittest.main()
