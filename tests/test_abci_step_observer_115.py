"""Node #115 shared value observer (first stage) and its wall-clock tuple provider. Mutations stay in a copied image."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
import abci_step_observer_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-abci-step-observer-115/evidence.json'


class AbciStepObserver115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_observer_shape(self):
        obs = self.result['observer']
        self.assertEqual(obs['fde'], {'start_va': '0x1547530', 'end_va': '0x1548ba3'})
        self.assertEqual(obs['count_multiplier']['factor'], 50)
        self.assertEqual(obs['saturation_constant']['value'], 2.0 ** 64)
        self.assertEqual(obs['tuple_call']['target_va'], '0x1629690')
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

    def test_provider_and_census(self):
        prov = self.result['provider']
        self.assertEqual(prov['clock']['edi'], 0)
        self.assertEqual(prov['date_call']['target_va'], '0x1628f50')
        census = self.result['census']
        self.assertEqual(census['observer_slot_calls'], 68)
        self.assertEqual(census['observer_direct_calls'], 0)
        self.assertEqual(census['observer_relative_relocations'], ['0x64e1010'])
        self.assertIn('0x5b2a24c', census['slot_call_sites'])

    def test_committed_packet_matches(self):
        self.assertEqual(packet.render(self.result), PACKET.read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(packet.main(['--out', tmp, '--check']), 0)

    def _patch(self, va, new):
        broken = bytearray(self.data)
        off, old = packet.read_va(self.data, va, len(new))
        self.assertEqual(len(old), len(new))
        broken[off:off + len(new)] = new
        return bytes(broken)

    def _rejects(self, data):
        with self.assertRaises(ValueError):
            packet.bind(data, self.fdes)

    def test_multiplier_immediate_rejected(self):
        # mov ecx, 50 -> mov ecx, 49
        self._rejects(self._patch(0x15475ba + 1, b'\x31'))

    def test_rollover_compare_offset_rejected(self):
        # cmp [rbx+0x240], edi -> cmp [rbx+0x248], edi
        self._rejects(self._patch(0x1547562 + 2, b'\x48'))

    def test_daily_sum_store_rejected(self):
        # movsd [rbx+0x210], xmm1 -> movsd [rbx+0x218], xmm1
        self._rejects(self._patch(0x1547758 + 4, b'\x18'))

    def test_deque_push_front_rejected(self):
        # dec rsi -> inc rsi (push_back-like head move)
        self._rejects(self._patch(0x15477ad + 2, b'\xc6'))

    def test_running_max_rejected(self):
        # maxsd -> minsd
        self._rejects(self._patch(0x15478dc + 2, b'\x5d'))

    def test_provider_clock_id_rejected(self):
        # xor edi, edi -> xor esi, esi
        self._rejects(self._patch(0x162969d + 1, b'\xf6'))

    def test_provider_epoch_days_rejected(self):
        self._rejects(self._patch(0x162972a + 2, struct.pack('<I', 719162)))

    def test_extra_observer_slot_call_rejected(self):
        pad = packet.OBSERVER_END
        _, run = packet.read_va(self.data, pad, 6)
        if run != b'\xcc' * 6:
            self.skipTest('no int3 padding after the observer FDE')
        disp = packet.OBSERVER_SLOT - (pad + 6)
        self._rejects(self._patch(pad, b'\xff\x15' + struct.pack('<i', disp)))



class ExactTypeControls(unittest.TestCase):
    def test_read_rip_fixed_reloc_frame_census_require_exact_types(self):
        import struct
        from unittest import mock
        class HexStr(str):
            pass
        data = (b'\xe8' + struct.pack('<i', 0x100 - 5) + b'\x90\x90'
                + b'\xff\x15' + struct.pack('<i', 0x200 - 13))
        secs = [{'type': 1, 'address': 0, 'size': len(data), 'offset': 0, 'name': '.text'}]
        with mock.patch.object(packet, 'sections', lambda data: secs):
            self.assertEqual(packet.read_va(data, 5, 2), (5, b'\x90\x90'))
            self.assertEqual(packet.rip_target(data, 0, b'\xe8', 5), 0x100)
            self.assertIsNone(packet.fixed(data, 5, '9090'))
            self.assertEqual(packet.relocations(data), [])
            self.assertEqual(packet.frame([{'start': 0, 'end': 16}], 5), (0, 16))
            self.assertEqual(packet.text_census(data, 0x100, 0x200),
                             ([(0, 'e8')], [(7, 'ff15')]))
            for fn, args in ((packet.read_va, (bytearray(data), 5, 2)),
                             (packet.read_va, (data, 5.0, 2)),
                             (packet.read_va, (data, 5, True)),
                             (packet.rip_target, (data, 0, bytearray(b'\xe8'), 5)),
                             (packet.rip_target, (data, 0, b'\xe8', 5.0)),
                             (packet.fixed, (data, 5.0, '9090')),
                             (packet.fixed, (data, 5, HexStr('9090'))),
                             (packet.relocations, (bytearray(data),)),
                             (packet.frame, ([{'start': 0, 'end': 16}], 5.0)),
                             (packet.text_census, (bytearray(data), 0x100, 0x200)),
                             (packet.text_census, (data, float(0x100), 0x200)),
                             (packet.text_census, (data, 0x100, float(0x200)))):
                with self.assertRaises(ValueError):
                    fn(*args)


import struct
from unittest import mock


class TruncatedInputRegressionTests(unittest.TestCase):

    SECTIONS = [
        {'name': '.text', 'type': 1, 'address': 0x100000, 'offset': 0, 'size': 0x8000},
        {'name': '.rodata', 'type': 1, 'address': 0x200000, 'offset': 0x8000, 'size': 0x4000},
        {'name': '.rela.dyn', 'type': 4, 'address': 0x300000, 'offset': 0xC000, 'size': 96},
        {'name': '.dynsym', 'type': 11, 'address': 0x310000, 'offset': 0xC100, 'size': 96},
        {'name': '.dynstr', 'type': 3, 'address': 0x320000, 'offset': 0xC200, 'size': 0x100},
    ]

    def _data(self):
        data = bytearray(0x10000)
        data[0x10:0x16] = b'\xff\x15' + struct.pack('<i', 10)
        return bytes(data)

    def _patch_sections(self, secs):
        return mock.patch.object(packet, 'sections', lambda data: secs)

    def test_frame_validates_reached_records(self):
        self.assertEqual(packet.frame([{'start': 0x1000, 'end': 0x2000}], 0x1500), (0x1000, 0x2000))
        for bad in ([{'end': 0x2000}], [{'start': float(0x1000), 'end': 0x2000}]):
            with self.assertRaises(ValueError):
                packet.frame(bad, 0x1500)

    def test_respelled_fde_fields_refuse(self):
        # A str-subclass key hash-equal to 'start'/'end' in an
        # fde record supplied that field to frame() through dict
        # lookup. Exact stored keys behave the same, and an
        # unreached record's respelled 'end' stays unread.
        class Resp(str):
            pass

        def respell(record, field):
            record = dict(record)
            record[Resp(field)] = record.pop(field)
            return record

        good = [{'start': 0x1000, 'end': 0x2000}]
        self.assertEqual(packet.frame(good, 0x1500), (0x1000, 0x2000))
        with self.assertRaises(ValueError):
            packet.frame([respell(good[0], 'start')], 0x1500)
        with self.assertRaises(ValueError):
            packet.frame([respell(good[0], 'end')], 0x1500)
        self.assertEqual(packet.frame(good + [{'start': 0x9000, Resp('end'): 0xA000}], 0x1500), (0x1000, 0x2000))

    def test_text_census_requires_one_text_section(self):
        with self._patch_sections([{'name': '.rodata', 'type': 1, 'address': 0x200000, 'offset': 0, 'size': 0x100}]):
            with self.assertRaises(ValueError):
                packet.text_census(self._data(), 0x1000, 0x2000)

    def test_read_helpers_refuse_short_input(self):
        data = self._data()
        with self._patch_sections(self.SECTIONS):
            with self.assertRaises(ValueError):
                packet.rip_target(data, 0x100010, b'\xff\x15', 5)
            with self.assertRaises(ValueError):
                packet.fixed(data, 0x100010, '')
            with self.assertRaises(ValueError):
                packet.read_va(data, 0x100010, -1)

    def test_render_rejects_fabricated_values(self):
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        # The one float bind() emits (saturation constant 2.0 ** 64)
        # must render, byte-identical to the committed evidence;
        # every other float stays fabricated.
        self.assertEqual(
            packet.render({'a': 2.0 ** 64}),
            b'{\n  "a": 1.8446744073709552e+19\n}\n')
        for bad in ({'a': b'x'}, {1: 'a'}, {'a': 1.5},
                    {'a': float('inf')}, {'a': float('nan')},
                    {'a': [{'b': b'x'}]}):
            with self.assertRaises(ValueError):
                packet.render(bad)

    def test_render_refuses_non_dict(self):
        with self.assertRaises(ValueError):
            packet.render([1])


class RipTargetRangeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = packet.TARGET.read_bytes()
        cls.va, cls.prefix, cls.length, cls.expect = packet.REFERENCES[0]

    def test_reference_target_kept(self):
        self.assertEqual(
            packet.rip_target(self.data, self.va, self.prefix, self.length),
            self.expect)

    def test_negative_target_rejected(self):
        broken = bytearray(self.data)
        off, _ = packet.read_va(self.data, self.va + len(self.prefix), 4)
        broken[off:off + 4] = struct.pack('<i', -(self.va + self.length) - 1)
        with self.assertRaises(ValueError):
            packet.rip_target(bytes(broken), self.va, self.prefix, self.length)

    def test_empty_prefix_rejected(self):
        with self.assertRaises(ValueError):
            packet.rip_target(self.data, self.va, b'', self.length)

class ReadVaRangeTest(unittest.TestCase):
    def test_zero_and_crossing_spans_rejected(self):
        data = bytes(range(256))
        secs = [{'type': 1, 'address': 0x1000, 'size': 0x100, 'offset': 0x40, 'name': '.text'}]
        with mock.patch.object(packet, 'sections', lambda data: secs):
            for va, size in ((0x1100, 0), (0x1010, 0), (0x1010, -1)):
                with self.subTest(va=va, size=size), self.assertRaises(ValueError):
                    packet.read_va(data, va, size)
            self.assertEqual(packet.read_va(data, 0x1010, 4), (0x50, data[0x50:0x54]))
        wrap = [{'type': 1, 'address': (1 << 64) - 8, 'size': 16, 'offset': 0, 'name': '.text'}]
        with mock.patch.object(packet, 'sections', lambda data: wrap):
            with self.assertRaises(ValueError):
                packet.read_va(data, (1 << 64) - 4, 8)


class RenderCycleTest(unittest.TestCase):
    def test_cyclic_evidence_refuses_shared_renders(self):
        # The recursive render check had no cycle guard: a cyclic
        # exact dict/list recursed until RecursionError instead of
        # refusing with ValueError. A shared acyclic sub-record
        # still renders in each place it appears.
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        shared = {'x': 1}
        self.assertEqual(
            packet.render({'a': shared, 'b': shared}),
            b'{\n  "a": {\n    "x": 1\n  },\n  "b": {\n    "x": 1\n  }\n}\n')
        cyclic = {}
        cyclic['self'] = cyclic
        with self.assertRaises(ValueError):
            packet.render(cyclic)
        loop = []
        loop.append(loop)
        with self.assertRaises(ValueError):
            packet.render({'a': loop})


class AbciStepObserverSurrogateRenderTest(unittest.TestCase):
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
