"""Node #115 Locus field scl. Mutations stay in a copied image."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
import locus_scl_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-locus-scl-115/evidence.json'


class LocusSclTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        cls.result = packet.bind(cls.data)

    def test_scl_is_spot_clearinghouse(self):
        self.assertEqual(self.result['struct_name']['text'],
                         'struct SpotClearinghouse with 14 elements')
        self.assertEqual(len(self.result['fields']), 15)
        self.assertEqual(self.result['fields']['1']['key'], 'user_states')
        self.assertEqual(len(self.result['missing_field_errors']), 8)
        self.assertFalse(self.result['fields']['13']['required'])
        self.assertFalse(self.result['gates_changed'])

    def test_committed_packet_matches(self):
        self.assertEqual(packet.render(self.result), PACKET.read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(packet.main(['--out', tmp, '--check']), 0)

    def _off(self, data, va):
        sec = next(s for s in sections(data)
                   if s['type'] != 8 and s['address'] <= va < s['address'] + s['size'])
        return sec['offset'] + va - sec['address']

    def _patch(self, data, va, new):
        off = self._off(data, va)
        broken = bytearray(data)
        broken[off:off + len(new)] = new
        return bytes(broken)

    def _bump_rel32(self, data, va, by=1):
        rel = struct.unpack('<i', packet.read_va(data, va, 4))[0]
        return self._patch(data, va, struct.pack('<i', rel + by))

    def _rejects(self, data, why):
        with self.assertRaisesRegex(ValueError, why):
            packet.bind(data)

    def test_locus_call_rejected(self):
        self._rejects(self._bump_rel32(self.data, packet.LOCUS_CALL + 1), 'branch at 0x332cd98')

    def test_marker_compare_rejected(self):
        # cmp al,0x90 -> 0x91
        self._rejects(self._patch(self.data, 0x31b54d8, b'\x91'), 'fixmap below')

    def test_key_slot_rejected(self):
        self._rejects(self._bump_rel32(self.data, packet.KEY_CALL + 2, 8), 'not through slot')

    def test_key_clamp_rejected(self):
        # cmp cl,0xe -> 0xf
        self._rejects(self._patch(self.data, 0x33f3042, b'\x0f'), 'clamped to 14')

    def test_field_table_rejected(self):
        self._rejects(self._bump_rel32(self.data, packet.FIELD_TABLE + 4 * 3), 'field table entry 3')

    def test_duplicate_branch_rejected(self):
        self._rejects(self._bump_rel32(self.data, 0x31b62cd), 'branch at 0x31b62cb')

    def test_field_name_rejected(self):
        # user_states -> uaer_states
        self._rejects(self._patch(self.data, 0x79310b, b'a'), 'string at 0x79310a')

    def test_name_length_rejected(self):
        self._rejects(self._patch(self.data, 0x31b7fb8 + 17, b'\x0c'), 'does not store length 11')

    def test_decoder_call_rejected(self):
        self._rejects(self._bump_rel32(self.data, 0x31b6186), 'branch at 0x31b6185')

    def test_missing_template_rejected(self):
        self._rejects(self._bump_rel32(self.data, 0x31b6a25), 'lea at 0x31b6a22')

    def test_struct_name_rejected(self):
        # 14 elements -> 15 elements
        self._rejects(self._patch(self.data, 0x796322 + 31, b'5'), 'string at 0x796322')

    def test_record_length_rejected(self):
        self._rejects(self._patch(self.data, packet.NAME_RECORD + 8, b'\x2a'), 'has length 42')

    def test_holder_rejected(self):
        saved = packet.KEY_READER
        packet.KEY_READER = packet.SCL
        try:
            with self.assertRaisesRegex(ValueError, 'not in function'):
                packet.holders(self.data)
        finally:
            packet.KEY_READER = saved



class ExactTypeControls(unittest.TestCase):
    def test_exact_operand_types(self):
        import struct
        from unittest import mock
        class ResultDict(dict):
            pass
        raw = bytearray(200)
        raw[0:6] = b'\xff\x15' + struct.pack('<i', 0x200 - 6)
        raw[64:88] = struct.pack('<QQq', 0x300, 8, 0x400)
        data = bytes(raw)
        secs = [{'type': 1, 'address': 0, 'size': len(data), 'offset': 0, 'name': '.text'},
                {'type': 4, 'address': 0x1000, 'size': 24, 'offset': 64, 'name': '.rela.dyn'}]
        with mock.patch.object(packet, 'sections', lambda data: secs):
            self.assertEqual(packet.read_va(data, 0, 2), b'\xff\x15')
            self.assertEqual(packet.rel_target(data, 0, 6), 0x200)
            self.assertEqual(packet.relocation(data, 0x300), 0x400)
            for fn, args in ((packet.read_va, (bytearray(data), 0, 2)),
                             (packet.read_va, (data, True, 2)),
                             (packet.read_va, (data, 0, True)),
                             (packet.rel_target, (bytearray(data), 0, 6)),
                             (packet.relocation, (bytearray(data), 0x300)),
):
                with self.assertRaises(ValueError):
                    fn(*args)
        # Negative sizes shrink the containment check and slice
        # almost the whole section; a rel32 needs an opcode byte
        # plus its 4 displacement bytes; the field table has
        # exactly 15 entries, so bool/out-of-range indexes must
        # not alias entry 1 or read the adjacent dword.
        with mock.patch.object(packet, 'sections', lambda data: secs):
            for fn, args in ((packet.read_va, (data, 0, -1)),
                             (packet.read_va, (data, -1, 2)),
                             (packet.rel_target, (data, 0, 4)),
                             (packet.rel_target, (data, 0, -5)),
                             (packet.table_entry, (data, True)),
                             (packet.table_entry, (data, -1)),
                             (packet.table_entry, (data, 15)),
                             (packet.table_entry, (data, 1.0))):
                with self.assertRaises(ValueError):
                    fn(*args)
        with self.assertRaises(ValueError):
            packet.bind(bytearray(data))
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaises(ValueError):
            packet.render(ResultDict(a=1))


class LocusSclRenderExactTest(unittest.TestCase):
    def test_render_requires_exact_nested_evidence(self):
        # Only the top-level dict was exact-checked: fabricated
        # nested values rendered as if they were bind evidence.
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        shared = {'x': 1}
        self.assertEqual(
            packet.render({'a': shared, 'b': shared}),
            b'{\n  "a": {\n    "x": 1\n  },\n  "b": {\n    "x": 1\n  }\n}\n')
        for bad in ({'a': 1.5}, {'a': (1,)}, {1: 'a'},
                    {'a': b'x'}, {'a': float('nan')}):
            with self.assertRaises(ValueError):
                packet.render(bad)
        cyclic = {}
        cyclic['self'] = cyclic
        with self.assertRaises(ValueError):
            packet.render(cyclic)
        loop = []
        loop.append(loop)
        with self.assertRaises(ValueError):
            packet.render({'a': loop})


if __name__ == '__main__':
    unittest.main()
