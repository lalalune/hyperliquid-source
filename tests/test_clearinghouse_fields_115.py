"""Node #115 Clearinghouse and PerpMeta field tables. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
import clearinghouse_fields_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-clearinghouse-fields-115/evidence.json'


class ClearinghouseFieldsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        cls.result = packet.bind(cls.data)

    def test_tables(self):
        fields = self.result['clearinghouse']['fields']
        self.assertEqual(len(fields), 19)
        by_name = {f['name']: f for f in fields}
        self.assertEqual(by_name['total_net_deposit']['offset'], '0x4a8')
        self.assertEqual(by_name['halted_assets']['index'], 9)
        self.assertEqual(by_name['moh']['index'], 17)
        meta = {f['name']: f['offset'] for f in self.result['perp_meta']['fields']}
        self.assertEqual(meta, {'universe': '0x0', 'pdi': '0x50', 'marginTableIdToMarginTable': '0x30',
                                'collateralToken': '0x58', 'collateralTokenName': '0x18'})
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
            packet.bind(data)

    def test_name_byte_rejected(self):
        # total_net_deposit -> uotal_net_deposit
        self._rejects(self._patch(0x7d19e3, b'u'))

    def test_offset_rejected(self):
        # mov rsi,[rbx+0x4a8] -> [rbx+0x4b0]
        self._rejects(self._patch(0x4482341 + 3, b'\xb0'))

    def test_index_rejected(self):
        # halted_assets index 9 -> 8
        self._rejects(self._patch(0x445deae + 1, b'\x08'))

    def test_unknown_index_rejected(self):
        self._rejects(self._patch(0x445e0da + 1, b'\x14'))

    def test_helper_call_rejected(self):
        # call 0x44f46e0 retargeted by one byte
        self._rejects(self._patch(0x448240d + 1, b'\x00'))

    def test_meta_call_rejected(self):
        self._rejects(self._patch(0x4482213 + 1, b'\x00'))

    def test_perp_meta_offset_rejected(self):
        # lea rcx,[rbx+0x58] -> [rbx+0x60]
        self._rejects(self._patch(0x3c40503 + 3, b'\x60'))

    def test_perp_meta_name_rejected(self):
        # collateralToken -> CollateralToken
        self._rejects(self._patch(0x7bbf0d, b'C'))


class ExactTypeControls(unittest.TestCase):
    def test_exact_operands(self):
        class Text(str):
            pass
        class Len(int):
            pass
        class Map(dict):
            pass
        import struct as _s
        buf = bytearray(64)
        buf[0:3] = b'\x48\x8d\x35'
        buf[3:7] = _s.pack('<i', 10)
        buf[7] = 0xba
        buf[8:12] = _s.pack('<I', 4)
        buf[17:21] = b'meta'
        data = bytes(buf)
        # These synthetic addresses index a flat buffer. The packet tests cover ELF mapping.
        with patch.object(packet, 'read_va', lambda buf_, va, n: buf_[va:va+n]):
            self.assertIsNone(packet.fixed(data, 17, '6d657461'))
            self.assertEqual(packet.name_at(data, 0, 4), (17, 'meta'))
            # A str-subclass expectation spells the bytes it checks,
            # a bytes expectation crashed raw in fromhex, and an
            # empty expectation checked nothing.
            for expect in (Text('6d657461'), b'6d657461', ''):
                with self.assertRaisesRegex(ValueError, 'exact|non-empty'):
                    packet.fixed(data, 17, expect)
            # The name length is a mov edx, imm32: bool True aliases
            # length 1, and float/negative/wider-than-dword lengths
            # crashed raw in struct.pack.
            for length in (True, Len(4), 4.0, 0, -1, 1 << 32):
                with self.assertRaisesRegex(ValueError, 'exact dword'):
                    packet.name_at(data, 0, length)
        self.assertEqual(packet.render({'b': 1}), b'{\n  "b": 1\n}\n')
        for result in (Map({'b': 1}), [('b', 1)], 'meta'):
            with self.assertRaisesRegex(ValueError, 'exact dict'):
                packet.render(result)


    def test_va_and_data_operands_exact(self):
        import struct as _s
        buf = bytearray(64)
        buf[0:3] = b'\x48\x8d\x35'
        buf[3:7] = _s.pack('<i', 10)
        buf[7] = 0xba
        buf[8:12] = _s.pack('<I', 4)
        buf[17:21] = b'meta'
        buf[21] = 0xe8
        buf[22:26] = _s.pack('<i', 100)
        data = bytes(buf)
        with patch.object(packet, 'read_va', lambda buf_, va, n: buf_[va:va+n]):
            self.assertIsNone(packet.fixed(data, 17, '6d657461'))
            self.assertEqual(packet.name_at(data, 0, 4), (17, 'meta'))
            self.assertEqual(packet.call_target(data, 21), 21 + 5 + 100)
            for make in (lambda: packet.fixed(data, True, '6d657461'),
                         lambda: packet.fixed(data, 17.0, '6d657461'),
                         lambda: packet.fixed(bytearray(data), 17, '6d657461'),
                         lambda: packet.rip_lea_target(data, True),
                         lambda: packet.call_target(data, 21.0),
                         lambda: packet.name_at(data, True, 4),
                         lambda: packet.name_at(bytearray(data), 0, 4)):
                with self.assertRaisesRegex(ValueError, 'exact bytes data'):
                    make()


class ClearinghouseFieldsSurrogateRender1815Test(unittest.TestCase):
    def test_render_refuses_surrogate_text_1815(self):
        # Exact str keys/values were accepted without a UTF-8
        # check, so a lone surrogate rendered as the invalid
        # JSON escape for U+D800 instead of refusing.
        self.assertEqual(packet.render({'a': 'x'}),
                         b'{\n  "a": "x"\n}\n')
        for bad in ({'a': '\ud800'}, {'\ud800': 1},
                    {'a': ['\udfff']}, {'a': ('\ud800',)}):
            with self.assertRaises(ValueError):
                packet.render(bad)


class ClearinghouseFieldsPinnedConstants0345Test(unittest.TestCase):
    def test_pinned_constants_refused_0345(self):
        # A rebound field row spelled meta at another
        # offset, HELPER_CALLS={} skipped the four helper
        # call checks, PERP_META=() skipped the five
        # PerpMeta fields, and a rewritten serializer
        # address/digest was spelled as this binding.
        names = ('RELATIVE', 'TARGET', 'PACKET', 'SHA256', 'CH_SERIALIZER', 'CH_MATCHER', 'META_SERIALIZER', 'CLEARINGHOUSE', 'HELPER_CALLS', 'UNKNOWN_STORE', 'PERP_META', 'META_CALL')
        saved = {name: getattr(packet, name) for name in names}
        try:
            for field in names:
                setattr(packet, field, 0)
                with self.assertRaisesRegex(
                        ValueError, 'not the pinned value'):
                    packet.bind(b'')
                setattr(packet, field, saved[field])
            del packet.RELATIVE
            with self.assertRaisesRegex(
                    ValueError, 'not the pinned value'):
                packet.bind(b'')
        finally:
            for name, value in saved.items():
                setattr(packet, name, value)
        self.assertEqual(packet.render({'a': 'x'}),
                         b'{\n  "a": "x"\n}\n')


if __name__ == '__main__':
    unittest.main()
