"""Node #115 blp mode call, side predicate and move_token pair. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import blp_mode_call_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-blp-mode-call-115/evidence.json'


class BlpModeCallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_censuses(self):
        self.assertEqual(self.result['mode_call_0x5609fb0']['direct_calls'], 7)
        self.assertEqual(self.result['move_0x5580d10']['direct_calls'], 51)
        self.assertEqual(self.result['mode_call_0x5609fb0']['switch_arms'],
                         {'0': '0x57cbfeb', '1': '0x57cbe4b', '2': '0x57cbf16', '3': '0x57cbfe6'})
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

    def test_first_mode_rejected(self):
        # mov r8d, 3 -> mov r8d, 2
        self._rejects(self._patch(0x558193d + 2, b'\x02'))

    def test_side_mask_rejected(self):
        # and ecx, 1 -> and ecx, 3
        self._rejects(self._patch(0x55a0e61 + 2, b'\x03'))

    def test_predicate_side_rejected(self):
        # xor al, 1 -> xor al, 0
        self._rejects(self._patch(0x369b5cd + 1, b'\x00'))

    def test_predicate_key_length_rejected(self):
        # memcmp length 0x14 -> 0x10
        self._rejects(self._patch(0x369b3f9 + 1, b'\x10'))

    def test_mode_arm_rejected(self):
        # mov eax, 3 -> mov eax, 2 in the mode 3 arm
        self._rejects(self._patch(0x57cbfe6 + 1, b'\x02'))

    def test_ctr_offset_rejected(self):
        # [rsi+0xab0] -> [rsi+0xab8]
        self._rejects(self._patch(0x5580d32 + 3, b'\xb8'))

    def test_leg_mode_rejected(self):
        # mov r8d, 1 -> mov r8d, 0 for the to_spot leg
        self._rejects(self._patch(0x55812a9 + 2, b'\x00'))

    def test_string_rejected(self):
        # 'move_token from_spot' -> 'move_token frem_spot'
        self._rejects(self._patch(packet.FROM_SPOT[0] + 14, b'e'))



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
        data = b'\xe8\x00\x00\x00\x00'
        # These synthetic addresses index a flat buffer. The packet tests cover ELF mapping.
        with patch.object(packet, 'read_va', lambda buf, va, n: buf[va:va+n]):
            self.assertEqual(packet.call_target(data, 0), 5)
        self.assertEqual(packet.render({'b': 1}), b'{\n  "b": 1\n}\n')
        for fn, args in ((packet.call_target, (Blob(data), 0)),
                         (packet.call_target, (data, True)),
                         (packet.call_target, (data, Va(0))),
                         (packet.table_arm, (Blob(data), 0)),
                         (packet.table_arm, (data, True)),
                         (packet.table_arm, (data, Va(0))),
                         (packet.bind, (Blob(data), [])),
                         (packet.bind, (data, ())),
                         (packet.bind, (data, Keys([]))),
                         (packet.render, (Map({'b': 1}),)),
                         (packet.render, ([('b', 1)],))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)


class ModeRangeControls(unittest.TestCase):
    def test_mode_outside_eight_arm_switch_rejected(self):
        import struct
        # Flat buffer standing in for the mapped table page: entry i
        # holds displacement i * 16, with readable dwords on both
        # sides of the eight entries so an out-of-range mode would
        # silently return a neighbouring dword as an arm.
        data = b''.join(struct.pack('<i', i * 16) for i in range(-2, 14))

        def read_va(buf, va, n):
            off = va - packet.MODE_TABLE + 8
            if off < 0 or off + n > len(buf):
                raise ValueError('unmapped')
            return buf[off:off + n]

        with patch.object(packet, 'read_va', read_va):
            for mode in (0, 3, 7):
                self.assertEqual(packet.table_arm(data, mode),
                                 packet.MODE_TABLE + mode * 16)
            for mode in (-1, 8, 255):
                with self.assertRaisesRegex(ValueError, 'eight-arm'):
                    packet.table_arm(data, mode)



class BlpModeCallRenderExactTest(unittest.TestCase):
    def test_render_requires_exact_nested_evidence(self):
        # Fabricated nested values rendered as if bind evidence.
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



class BlpModeCallSurrogateRenderTest(unittest.TestCase):
    def test_render_refuses_surrogate_text(self):
        # Exact str keys/values were accepted without a UTF-8
        # check, so a lone surrogate rendered as the invalid
        # JSON escape for U+D800 instead of refusing.
        self.assertEqual(packet.render({'a': 'x'}), b'{\n  "a": "x"\n}\n')
        for bad in ({'a': '\ud800'}, {'\ud800': 1}, {'a': ['\udfff']}):
            with self.assertRaises(ValueError):
                packet.render(bad)


if __name__ == '__main__':
    unittest.main()
