"""Node #115 block-step timer specialization and its five call sites. Mutations stay in a copied image."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
import abci_step_timer_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-abci-step-timer-115/evidence.json'


class AbciStepTimer115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_five_sites_pass_tags_zero_to_four(self):
        self.assertEqual([row['tag'] for row in self.result['sites']], [0, 1, 2, 3, 4])
        self.assertEqual([row['site_va'] for row in self.result['sites']],
                         ['0x5486544', '0x5a067ec', '0x5a06b29', '0x5a06e11', '0x5a0784c'])
        self.assertFalse(self.result['census']['tag_5_passed'])
        self.assertEqual(self.result['census']['host_direct_calls'], 1)
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

    def test_recorder_clock_conversion_and_sink(self):
        rec = self.result['recorder']
        self.assertEqual(rec['fde'], {'start_va': '0x5b2a130', 'end_va': '0x5b2aa61'})
        self.assertEqual(rec['clock']['import'], 'clock_gettime')
        self.assertEqual(rec['clock']['edi'], 1)
        self.assertEqual(rec['difference']['nanos_divisor'], 1e9)
        self.assertEqual(rec['sink_call']['target_va'], '0x1547530')
        self.assertEqual((rec['location']['path'], rec['location']['line'], rec['location']['column']),
                         ('node/src/group_and_seq_sampler.rs', 169, 10))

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

    def test_site_tag_immediate_rejected(self):
        # DeliverSignedActions site: mov esi, 2 -> mov esi, 5.
        self._rejects(self._patch(0x5a06b24 + 1, b'\x05'))

    def test_second_clock_id_rejected(self):
        self._rejects(self._patch(0x5b2a1ec + 1, b'\x00'))

    def test_nanos_divisor_operand_rejected(self):
        self._rejects(self._patch(0x5b2a1cc + 4, b'\x7d'))

    def test_checkpoint_reset_store_rejected(self):
        self._rejects(self._patch(0x5b2a1f6, b'\x49\x89\x07'))

    def test_location_line_rejected(self):
        self._rejects(self._patch(packet.LOCATION + 16, struct.pack('<I', 170)))

    def test_host_tag_load_rejected(self):
        self._rejects(self._patch(0x4da7e67 + 2, b'\x07'))

    def test_block_guard_rejected(self):
        # EndBlock site guard: cmp [rdi+0x12a0] -> cmp [rdi+0x12a8].
        self._rejects(self._patch(0x5a06df4 + 3, b'\xa8'))

    def test_extra_recorder_call_rejected(self):
        pad = packet.RECORDER_END
        _, run = packet.read_va(self.data, pad, 5)
        self.assertEqual(run, b'\xcc' * 5)
        self._rejects(self._patch(pad, b'\xe8' + struct.pack('<i', packet.RECORDER - (pad + 5))))



class ExactTypeControls(unittest.TestCase):
    def test_read_rip_fixed_and_branches_require_exact_types(self):
        import struct
        from unittest import mock
        class HexStr(str):
            pass
        data = b'\xe8' + struct.pack('<i', 0x100 - 5) + b'\x90\x90'
        secs = [{'type': 1, 'address': 0, 'size': len(data), 'offset': 0, 'name': '.text'}]
        with mock.patch.object(packet, 'sections', lambda data: secs):
            self.assertEqual(packet.read_va(data, 5, 2), (5, b'\x90\x90'))
            self.assertEqual(packet.rip_target(data, 0, b'\xe8', 5), 0x100)
            self.assertIsNone(packet.fixed(data, 5, '9090'))
            self.assertEqual(packet.direct_branches(data, 0x100), [(0, 'e8')])
            for fn, args in ((packet.read_va, (bytearray(data), 5, 2)),
                             (packet.read_va, (data, 5.0, 2)),
                             (packet.read_va, (data, 5, True)),
                             (packet.rip_target, (data, 0, bytearray(b'\xe8'), 5)),
                             (packet.rip_target, (data, 0, b'\xe8', 5.0)),
                             (packet.fixed, (data, 5.0, '9090')),
                             (packet.fixed, (data, 5, HexStr('9090'))),
                             (packet.direct_branches, (bytearray(data), 0x100)),
                             (packet.direct_branches, (data, float(0x100)))):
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

    def _dyn_data(self):
        data = bytearray(self._data())
        struct.pack_into('<I', data, 0xC100 + 24, 1)
        data[0xC200:0xC200 + 7] = b'\x00clock\x00'
        return bytes(data)

    def test_dynamic_symbol_refuses_out_of_range_indexes(self):
        data = self._dyn_data()
        with self._patch_sections(self.SECTIONS):
            self.assertEqual(packet.dynamic_symbol(data, 1), 'clock')
            for bad in (-1, 1000, 1.0):
                with self.assertRaises(ValueError):
                    packet.dynamic_symbol(data, bad)
        with self._patch_sections([{'name': '.text', 'type': 1, 'address': 0x100000, 'offset': 0, 'size': 0x100}]):
            with self.assertRaises(ValueError):
                packet.dynamic_symbol(data, 1)

    def test_direct_branches_requires_one_text_section(self):
        with self._patch_sections([{'name': '.rodata', 'type': 1, 'address': 0x200000, 'offset': 0, 'size': 0x100}]):
            with self.assertRaises(ValueError):
                packet.direct_branches(self._data(), 0x100000)

    def test_read_helpers_refuse_short_input(self):
        data = self._data()
        with self._patch_sections(self.SECTIONS):
            self.assertEqual(packet.rip_target(data, 0x100010, b'\xff\x15', 6), 0x100010 + 6 + 10)
            with self.assertRaises(ValueError):
                packet.rip_target(data, 0x100010, b'\xff\x15', 5)
            with self.assertRaises(ValueError):
                packet.read_va(data, 0x100010, -1)
            with self.assertRaises(ValueError):
                packet.fixed(data, 0x100010, '')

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

    def test_render_rejects_fabricated_values(self):
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        for bad in ({'a': b'x'}, {1: 'a'}, {'a': float('nan')}, {'a': [{'b': b'x'}]}):
            with self.assertRaises(ValueError):
                packet.render(bad)

    def test_render_refuses_non_dict(self):
        with self.assertRaises(ValueError):
            packet.render([1])


class TruncatedInputRegressionTests_pr13076(unittest.TestCase):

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

    def _dyn_data(self):
        data = bytearray(self._data())
        struct.pack_into('<I', data, 0xC100 + 24, 1)
        data[0xC200:0xC200 + 7] = b'\x00clock\x00'
        return bytes(data)

    def test_dynamic_symbol_refuses_out_of_range_indexes(self):
        data = self._dyn_data()
        with self._patch_sections(self.SECTIONS):
            self.assertEqual(packet.dynamic_symbol(data, 1), 'clock')
            for bad in (-1, 1000, 1.0):
                with self.assertRaises(ValueError):
                    packet.dynamic_symbol(data, bad)
        with self._patch_sections([{'name': '.text', 'type': 1, 'address': 0x100000, 'offset': 0, 'size': 0x100}]):
            with self.assertRaises(ValueError):
                packet.dynamic_symbol(data, 1)

    def test_direct_branches_requires_one_text_section(self):
        with self._patch_sections([{'name': '.rodata', 'type': 1, 'address': 0x200000, 'offset': 0, 'size': 0x100}]):
            with self.assertRaises(ValueError):
                packet.direct_branches(self._data(), 0x100000)

    def test_read_helpers_refuse_short_input(self):
        data = self._data()
        with self._patch_sections(self.SECTIONS):
            self.assertEqual(packet.rip_target(data, 0x100010, b'\xff\x15', 6), 0x100010 + 6 + 10)
            with self.assertRaises(ValueError):
                packet.rip_target(data, 0x100010, b'\xff\x15', 5)
            with self.assertRaises(ValueError):
                packet.read_va(data, 0x100010, -1)
            with self.assertRaises(ValueError):
                packet.fixed(data, 0x100010, '')

    def test_frame_validates_reached_records(self):
        self.assertEqual(packet.frame([{'start': 0x1000, 'end': 0x2000}], 0x1500), (0x1000, 0x2000))
        for bad in ([{'end': 0x2000}], [{'start': float(0x1000), 'end': 0x2000}]):
            with self.assertRaises(ValueError):
                packet.frame(bad, 0x1500)

    def test_render_rejects_fabricated_values(self):
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        for bad in ({'a': b'x'}, {1: 'a'}, {'a': 1.5}, {'a': [{'b': b'x'}]}):
            with self.assertRaises(ValueError):
                packet.render(bad)

    def test_render_refuses_non_dict(self):
        with self.assertRaises(ValueError):
            packet.render([1])


class TimerDivisorTest(unittest.TestCase):
    def test_render_only_accepts_measured_divisor_at_its_site(self):
        site = {'nanos_divisor': 1_000_000_000.0}
        record = {'recorder': {'difference': site}}
        self.assertIn(b'"nanos_divisor": 1000000000.0', packet.render(record))
        with self.assertRaises(ValueError):
            packet.render(site)
        site['nanos_divisor'] = 1.0
        with self.assertRaises(ValueError):
            packet.render(record)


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


class AbciStepTimerSurrogateRenderTest(unittest.TestCase):
    def test_render_refuses_surrogate_text(self):
        # Exact str keys/values were accepted without a UTF-8
        # check, so a lone surrogate rendered as the invalid
        # JSON escape for U+D800 instead of refusing.
        self.assertEqual(packet.render({'a': 'x'}), b'{\n  "a": "x"\n}\n')
        for bad in ({'a': '\ud800'}, {'\ud800': 1}, {'a': ['\udfff']}):
            with self.assertRaises(ValueError):
                packet.render(bad)



class ExactTypeRelocationControls(unittest.TestCase):
    def test_relocations_require_exact_bytes(self):
        import struct
        from unittest import mock
        data = struct.pack('<QQq', 0x100, 8, 0x200)
        secs = [{'type': 4, 'name': '.rela.dyn', 'offset': 0, 'size': len(data)}]
        with mock.patch.object(packet, 'sections', lambda data: secs):
            self.assertEqual(packet.relocations(data), [(0x100, 8, 0x200)])
            with self.assertRaises(ValueError):
                packet.relocations(bytearray(data))

if __name__ == '__main__':
    unittest.main()
