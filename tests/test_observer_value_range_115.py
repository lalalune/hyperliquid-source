"""Node #115 observer value clamps and day/window sums. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import observer_value_range_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-observer-value-range-115/evidence.json'


class ObserverValueRangeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_clamps(self):
        p = self.result['product_clamp']['samples']
        s = self.result['sum_clamp']['samples']
        self.assertEqual((p['1.5'], p['-2.0'], p['nan'], p['inf'], p['-0.0']), ('1.5', '0.0', '0.0', '0.0', '-0.0'))
        self.assertEqual((s['inf'], s['nan'], s['-inf']), ('1.8446744073709552e+19', '0.0', '0.0'))
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

    def test_census(self):
        census = self.result['census']
        self.assertEqual((census['owner_functions'], census['record_slot_calls'], census['constructor_slot_calls']),
                         (77, 68, 35))
        own = census['operands']
        self.assertEqual(len(own['0x208']['in_owner_functions']), 17)
        self.assertEqual(len(own['0x218']['in_owner_functions']), 13)
        record_208 = [a for a, f in own['0x208']['in_owner_functions'] if f == hex(packet.RECORD)]
        self.assertEqual(record_208, ['0x1547732', '0x1547740'])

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

    def test_x50_rejected(self):
        # mov ecx, 50 -> 51
        self._rejects(self._patch(0x15475ba + 1, b'\x33'))

    def test_overflow_saturation_rejected(self):
        # mov r14, -1 -> mov r14, 0x7fffffff
        self._rejects(self._patch(0x1548a0b + 3, b'\xff\xff\xff\x7f'))

    def test_normal_bound_rejected(self):
        # cmp edx, 0x3ff -> 0x3fe
        self._rejects(self._patch(0x1547634 + 2, b'\xfe'))

    def test_sign_branch_rejected(self):
        # jns -> js
        self._rejects(self._patch(0x154762f, b'\x78'))

    def test_saturation_constant_rejected(self):
        # 2^64 -> 2^65
        self._rejects(self._patch(packet.SATURATED + 6, b'\x00\x44'))

    def test_day_count_saturation_rejected(self):
        # cmovb rsi, rdx -> cmovae rsi, rdx
        self._rejects(self._patch(0x1547721 + 2, b'\x43'))

    def test_ring_limit_rejected(self):
        # mov [rbx+0x58], r12 -> [rbx+0x50]
        self._rejects(self._patch(0x15477cd + 3, b'\x50'))

    def test_window_sum_offset_rejected(self):
        # movsd [rbx+0x88], xmm0 -> [rbx+0x90]
        self._rejects(self._patch(0x1547898 + 4, b'\x90'))



class ExactTypeControls(unittest.TestCase):
    def test_read_text_slot_frame_disp_clamp_bind_render_exact(self):
        import math
        import struct
        from unittest import mock
        class Disp(int):
            pass
        class Value(float):
            pass
        class ResultDict(dict):
            pass
        code = (b'\xff\x15' + struct.pack('<i', 0x200 - 6) + b'\x90' * 10
                + b'\x48\x8b\x90' + struct.pack('<i', 0x208) + b'\x90' * 10)
        data = code + b'\x00' * 100
        secs = [{'type': 1, 'address': 0, 'size': len(data), 'offset': 0, 'name': '.text'}]
        with mock.patch.object(packet, 'sections', lambda data: secs):
            self.assertEqual(packet.read_va(data, 6, 2), b'\x90\x90')
            self.assertEqual(packet.text(data), (0, data))
            self.assertEqual(packet.slot_calls(data, 0x200), [0])
            frame = packet.framer([{'start': 0, 'end': 16}])
            self.assertEqual(frame(5), 0)
            self.assertEqual(packet.disp32_operands(data, 0x208), [18])
            for fn, args in ((packet.read_va, (bytearray(data), 6, 2)),
                             (packet.read_va, (data, True, 2)),
                             (packet.read_va, (data, 6, True)),
                             (packet.text, (bytearray(data),)),
                             (packet.slot_calls, (bytearray(data), 0x200)),
                             (packet.slot_calls, (data, float(0x200))),
                             (packet.framer, (({'start': 0, 'end': 16},),)),
                             (frame, (5.0,)),
                             (packet.disp32_operands, (bytearray(data), 0x208)),
                             (packet.disp32_operands, (data, Disp(0x208)))):
                with self.assertRaises(ValueError):
                    fn(*args)
        self.assertEqual(packet.bits(1.5), 0x3ff8000000000000)
        self.assertEqual(packet.keep_product(1.5), 1.5)
        self.assertEqual(packet.keep_product(-2.0), 0.0)
        self.assertEqual(packet.clamp_sum(math.inf), 1.8446744073709552e+19)
        for fn in (packet.bits, packet.keep_product, packet.clamp_sum):
            for bad in (1, True, Value(1.5)):
                with self.assertRaises(ValueError):
                    fn(bad)
        for args in ((bytearray(data), []), (data, ())):
            with self.assertRaises(ValueError):
                packet.bind(*args)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaises(ValueError):
            packet.render(ResultDict(a=1))

class NativeWidthControls(unittest.TestCase):
    def test_read_slot_frame_disp_native_width(self):
        import struct
        from unittest import mock
        code = (b'\xff\x15' + struct.pack('<i', 0x200 - 6) + b'\x90' * 10
                + b'\x48\x8b\x90' + struct.pack('<i', 0x208) + b'\x90' * 10)
        data = code + b'\x00' * 100
        secs = [{'type': 1, 'address': 0, 'size': len(data), 'offset': 0, 'name': '.text'}]
        with mock.patch.object(packet, 'sections', lambda data: secs):
            self.assertEqual(packet.read_va(data, 6, 2), b'\x90\x90')
            self.assertEqual(packet.read_va(data, 6, 0), b'')
            self.assertEqual(packet.slot_calls(data, 0x200), [0])
            self.assertEqual(packet.disp32_operands(data, 0x208), [18])
            self.assertEqual(packet.disp32_operands(data, -(1 << 31)), [])
            self.assertEqual(packet.framer([{'start': 0, 'end': 16}])(5), 0)
            for fn, args in ((packet.read_va, (data, 6, -1)),
                             (packet.read_va, (data, 6, -100)),
                             (packet.read_va, (data, -1, 2)),
                             (packet.read_va, (data, (1 << 64) - 1, 2)),
                             (packet.slot_calls, (data, -1)),
                             (packet.slot_calls, (data, 1 << 64)),
                             (packet.disp32_operands, (data, 1 << 31)),
                             (packet.disp32_operands, (data, -(1 << 31) - 1)),
                             (packet.framer, ([{'start': True, 'end': 16}],)),
                             (packet.framer, ([{'start': 0, 'end': 16.0}],)),
                             (packet.framer, ([{'start': 16, 'end': 16}],)),
                             (packet.framer, ([{'start': -1, 'end': 16}],))):
                with self.assertRaises(ValueError):
                    fn(*args)


class FramerEntryExactTypeControls(unittest.TestCase):
    def test_framer_entries_exact(self):
        class EntryDict(dict):
            pass
        self.assertEqual(packet.framer([{'start': 0, 'end': 16}])(5), 0)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        for fdes in ([EntryDict(start=0, end=16)],
                     [{'start': True, 'end': 16}],
                     [{'start': 0, 'end': True}]):
            with self.assertRaisesRegex(ValueError, 'exact'):
                packet.framer(fdes)



class ObserverValueRangeSurrogateRenderTest(unittest.TestCase):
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
