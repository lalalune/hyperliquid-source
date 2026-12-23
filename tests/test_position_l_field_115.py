"""Node #115 position field l as enum Leverage. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import position_l_field_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-position-l-field-115/evidence.json'


class PositionLFieldTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_censuses(self):
        self.assertEqual(self.result['name_lists'], {'0x6483c28': ['l', 'leverage', 'raw_usd', 'u'],
                                                     '0x6483c68': ['C', 'Cross', 'I', 'Isolated']})
        self.assertEqual(self.result['reference_census']['I'], ['0x4209b80', '0x420a0d0'])
        self.assertEqual(self.result['reference_census']['u'], ['0x4209b80', '0x420a0d0'])
        self.assertEqual(self.result['callers']['0x420a0d0'], [{'call': '0x448afdc', 'function': '0x448ae20'}])
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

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

    def test_json_tag_rejected(self):
        # cmp dword [rdi], 1 -> 2
        self._rejects(self._patch(0x420a0e5 + 2, b'\x02'))

    def test_json_l_offset_rejected(self):
        # lea rcx, [r15+4] -> [r15+8]
        self._rejects(self._patch(0x420a2fd + 3, b'\x08'))

    def test_json_u_offset_rejected(self):
        # mov rsi, [r15+8] -> [r15+0x10]
        self._rejects(self._patch(0x420a36a + 3, b'\x10'))

    def test_pack_c_value_rejected(self):
        # mov edx, [r15+4] -> [r15+8]
        self._rejects(self._patch(0x4209c4e + 3, b'\x08'))

    def test_key_string_rejected(self):
        # "I" -> "J"
        self._rejects(self._patch(0x7c84d3, b'J'))

    def test_variant_name_rejected(self):
        # "Isolated" -> "Jsolated"
        self._rejects(self._patch(0x459480, b'J'))

    def test_list_length_rejected(self):
        # name list length 4 -> 5
        self._rejects(self._patch(0x420ab71 + 1, b'\x05'))

    def test_caller_rejected(self):
        # call 0x420a0d0 -> call 0x420a0d1
        self._rejects(self._patch(0x448afdc + 1, b'\xf0'))

    def test_expecting_user_rejected(self):
        # one "enum Leverage" lea moves by one byte
        self._rejects(self._patch(0x25eb59b + 3, b'\x7b'))



class ExactTypeControls(unittest.TestCase):
    def test_exact_operand_types(self):
        from unittest import mock
        class FdesList(list): pass
        writers = [hex(packet.PACK_WRITER), hex(packet.JSON_WRITER)]
        census = {va: (['0x25eb590', '0x4229220', '0x5b097d0']
                       if va == packet.KEY_STRINGS['enum Leverage'] else writers)
                  for va in packet.KEY_STRINGS.values()}
        with mock.patch.object(packet, 'fixed', lambda *a: None), \
             mock.patch.object(packet, 'rip_target',
                               lambda d, va, p, l: next(x[3] for x in packet.REFERENCES if x[0] == va)), \
             mock.patch.object(packet, 'read_va', lambda d, va, n: packet.STRINGS[va]), \
             mock.patch.object(packet, 'relative_relocations', lambda d: {}), \
             mock.patch.object(packet, 'name_list', lambda d, r, va, c: packet.NAME_LISTS[va]), \
             mock.patch.object(packet, 'direct_calls',
                               lambda d, w: {packet.JSON_WRITER: [0x448afdc],
                                             packet.PACK_WRITER: [0x448ab8f]}[w]), \
             mock.patch.object(packet, 'frame',
                               lambda f, c: {0x448afdc: packet.JSON_ITEM,
                                             0x448ab8f: packet.PACK_ITEM}[c]), \
             mock.patch.object(packet, 'lea_census', lambda d, f, t: census):
            self.assertEqual(packet.bind(bytes(64), [])['sha256'], packet.SHA256)
            for args in ((bytearray(64), []), (bytes(64), FdesList())):
                with self.assertRaises(ValueError):
                    packet.bind(*args)

    def test_lea_census_exact_operands(self):
        import struct
        from unittest import mock
        target, base = 0x2000, 0x1000
        code = b'\x48\x8d\x35' + struct.pack('<i', target - (base + 7))

        class SubInt(int):
            pass

        with mock.patch.object(packet, 'text', lambda d: (base, code)), \
             mock.patch.object(packet, 'frame', lambda f, va: base):
            self.assertEqual(packet.lea_census(b'', [], (target,)),
                             {target: [hex(base)]})
            for args in ((bytearray(8), [], (target,)),
                         (b'', (), (target,)),
                         (b'', [], {target: 1}),
                         (b'', [], 'x'),
                         (b'', [], [True]),
                         (b'', [], [SubInt(target)]),
                         (b'', [], [target, target]),
                         (b'', [], [-1]),
                         (b'', [], [1 << 64])):
                with self.assertRaises(ValueError):
                    packet.lea_census(*args)

    def test_tampered_pinned_constants_refused_2115(self):
        # FIXED={}/REFERENCES=() returned the full layout
        # report with that evidence dropped; NAME_LISTS={}
        # reported empty name_lists beside the layout claim;
        # KEY_STRINGS without 'u' crashed raw with KeyError.
        saved = (packet.FIXED, packet.REFERENCES,
                 packet.NAME_LISTS, packet.KEY_STRINGS,
                 packet.JSON_WRITER)
        fields = ('FIXED', 'REFERENCES', 'NAME_LISTS',
                  'KEY_STRINGS', 'JSON_WRITER')
        try:
            for field, bad in (('FIXED', {}), ('REFERENCES', ()),
                               ('NAME_LISTS', {}),
                               ('KEY_STRINGS', {'I': 0x7c84d3}),
                               ('JSON_WRITER', 0)):
                setattr(packet, field, bad)
                try:
                    with self.assertRaisesRegex(
                            ValueError, 'not the pinned value'):
                        packet.bind(b'not the pinned artifact', [])
                finally:
                    setattr(packet, field,
                            saved[fields.index(field)])
        finally:
            (packet.FIXED, packet.REFERENCES, packet.NAME_LISTS,
             packet.KEY_STRINGS, packet.JSON_WRITER) = saved
        # Intact constants keep the original outcome.
        result = packet.bind(self.data, self.fdes)
        self.assertEqual(result['name_lists'],
                         self.result['name_lists'])
        self.assertEqual(result['callers'], self.result['callers'])

    def test_name_list_exact_operands(self):
        from unittest import mock

        class LyingRel(dict):
            def get(self, key, default=None):
                return 0x2000

        read = lambda d, va, n: (1).to_bytes(8, 'little') if n == 8 else b'l'
        with mock.patch.object(packet, 'read_va', read):
            self.assertEqual(
                packet.name_list(b'', {0x1000: 0x2000}, 0x1000, 1), ('l',))
            for args in ((bytearray(8), {0x1000: 0x2000}, 0x1000, 1),
                         (b'', LyingRel(), 0x1000, 1),
                         (b'', {True: 0x2000}, 1, 1),
                         (b'', {0x1000: 0x2000}, True, 1),
                         (b'', {0x1000: 0x2000}, 0x1000, True),
                         (b'', {}, 0x1000, -1),
                         (b'', {}, -1, 1),
                         (b'', {}, (1 << 64) - 8, 1)):
                with self.assertRaises(ValueError):
                    packet.name_list(*args)

if __name__ == '__main__':
    unittest.main()
