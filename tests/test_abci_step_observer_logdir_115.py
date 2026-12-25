"""Node #115 line writer constructors and where writers are stored. Mutations stay in a copied image."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import abci_step_observer_logdir_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-abci-step-observer-logdir-115/evidence.json'


class AbciStepObserverLogdirTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_census(self):
        w = self.result['writer_constructors']
        self.assertEqual((w['daily']['calls'], w['hourly']['calls']), (32, 27))
        self.assertEqual(w['functions_calling_either'], 22)
        self.assertEqual(self.result['observer_constructor']['calls'], 35)
        self.assertEqual(self.result['functions_calling_both'],
                         ['0x2af45f0', '0x2cc1120', '0x51c9cb0', '0x5a6bfb0'])
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

    def test_only_constructor_fills_state_offsets(self):
        census = self.result['writer_copy_census']
        self.assertEqual(census['non_stack_state_offset_mod_0x260'],
                         [['0x1548dad', '0x98'], ['0x1548dc4', '0x148']])
        self.assertEqual(census['mov_edx_0xb0'], 1189)

    def test_committed_packet_matches(self):
        self.assertEqual(packet.render(self.result), PACKET.read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(packet.main(['--out', tmp, '--check']), 0)

    def _offset(self, va):
        sec = next(s for s in sections(self.data)
                   if s['type'] != 8 and s['address'] <= va < s['address'] + s['size'])
        return sec['offset'] + va - sec['address']

    def _patch(self, va, new):
        broken = bytearray(self.data)
        off = self._offset(va)
        broken[off:off + len(new)] = new
        return bytes(broken)

    def _rejects(self, data):
        with self.assertRaises(ValueError):
            packet.bind(data, self.fdes)

    def test_hourly_byte_rejected(self):
        # mov byte [rbx+0xa8], 1 -> 0
        self._rejects(self._patch(0x1546046 + 6, b'\x00'))

    def test_slash_check_rejected(self):
        # cmp byte [r14], '/' -> '.'
        self._rejects(self._patch(0x1546747 + 3, b'\x2e'))

    def test_data_template_rejected(self):
        # {}/data/{} -> {}/dbta/{}
        self._rejects(self._patch(0x448b77 + 4, b'b'))

    def test_writer_name_rejected(self):
        # daily_liner -> daily_lineR
        self._rejects(self._patch(packet.DAILY_NAME[0] + 10, b'R'))

    def test_root_relocation_rejected(self):
        # root slot no longer resolves to the root cell: retarget the load
        self._rejects(self._patch(0x1546758 + 3, struct.pack('<i', 0)))

    def test_writer_placement_rejected(self):
        # lea rdi, [r12+0x720] -> [r12+0x7b8] (0x720 + 0x98)
        self._rejects(self._patch(0x51c9e9a + 4, b'\xb8\x07'))

    def test_observer_copy_length_rejected(self):
        # mov edx, 0x260 -> 0xb0 for the third observer copy
        self._rejects(self._patch(0x51c9e86 + 1, b'\xb0\x00'))

    def test_root_cell_initializer_rejected(self):
        # break the {}/code template the root initializer formats
        self._rejects(self._patch(0x43de2f + 3, b'C'))



class ExactTypeControls(unittest.TestCase):
    def test_read_rip_fixed_reloc_text_slot_frame_lea_writer_render_exact(self):
        import struct
        from unittest import mock
        class HexStr(str):
            pass
        class ResultDict(dict):
            pass
        code = (b'\xe8' + struct.pack('<i', 0x100 - 5) + b'\x90\x90'
                + b'\xff\x15' + struct.pack('<i', 0x200 - 13))
        data = code + b'\x00' * 300
        secs = [{'type': 1, 'address': 0, 'size': len(data), 'offset': 0, 'name': '.text'}]

        rela = bytearray(data)
        struct.pack_into('<QQq', rela, 280, 0x300, 8, 0x400)
        secs2 = secs + [{'type': 4, 'address': 0x1000, 'size': 24, 'offset': 280, 'name': '.rela.dyn'}]
        writer = b'\x48\x8d\xbb' + struct.pack('<i', 0x98) + b'\xba\xb0\x00\x00\x00' + b'\x00' * 100
        wsecs = [{'type': 1, 'address': 0, 'size': len(writer), 'offset': 0, 'name': '.text'}]
        with mock.patch.object(packet, 'sections', lambda data: secs2):
            self.assertEqual(packet.read_va(data, 5, 2), b'\x90\x90')
            self.assertEqual(packet.rip_target(data, 7, b'\xff\x15', 6), 0x200)
            self.assertIsNone(packet.fixed(data, 5, '9090'))
            self.assertEqual(packet.relative_relocations(bytes(rela)), {0x300: 0x400})
            self.assertEqual(packet.text(data), (0, data))
            self.assertEqual(packet.slot_calls(data, 0x200), [7])
            self.assertEqual(packet.frame_starts([{'start': 0, 'end': 16}])(5), (0, 16))
            self.assertEqual(packet.lea_rdi(b'\x48\x8d\x7d\x10', 0), (16, False))
            for fn, args in ((packet.read_va, (bytearray(data), 5, 2)),
                             (packet.read_va, (data, 5.0, 2)),
                             (packet.read_va, (data, 5, True)),
                             (packet.rip_target, (data, 7, bytearray(b'\xff\x15'), 6)),
                             (packet.rip_target, (data, 7, b'\xff\x15', 6.0)),
                             (packet.fixed, (data, 5.0, '9090')),
                             (packet.fixed, (data, 5, HexStr('9090'))),
                             (packet.relative_relocations, (bytearray(data),)),
                             (packet.text, (bytearray(data),)),
                             (packet.slot_calls, (bytearray(data), 0x200)),
                             (packet.slot_calls, (data, float(0x200))),
                             (packet.frame_starts, (({'start': 0, 'end': 16},),)),
                             (packet.lea_rdi, (bytearray(b'\x48\x8d\x7d\x10'), 0)),
                             (packet.lea_rdi, (b'\x48\x8d\x7d\x10', 0.0)),
                             (packet.writer_copies, (bytearray(writer),))):
                with self.assertRaises(ValueError):
                    fn(*args)
            with self.assertRaises(ValueError):
                packet.frame_starts([{'start': 0, 'end': 16}])(5.0)
        with mock.patch.object(packet, 'sections', lambda data: wsecs):
            self.assertEqual(packet.writer_copies(writer), (1, 1, [(7, 0x98)]))
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaises(ValueError):
            packet.render(ResultDict(a=1))


class RenderCycleTest(unittest.TestCase):
    def test_cyclic_evidence_refuses(self):
        # Cyclic exact dicts/lists recursed in render's check()
        # until RecursionError; exact acyclic evidence (including a
        # shared sub-record) renders the same.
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


class AbciStepObserverLogdirSurrogateRenderTest(unittest.TestCase):
    def test_render_refuses_surrogate_text(self):
        # Exact str keys/values were accepted without a UTF-8
        # check, so a lone surrogate rendered as the invalid
        # JSON escape for U+D800 instead of refusing.
        self.assertEqual(packet.render({'a': 'x'}),
                         b'{\n  "a": "x"\n}\n')
        for bad in ({'a': '\ud800'}, {'\ud800': 1}, {'a': ['\udfff']}):
            with self.assertRaises(ValueError):
                packet.render(bad)


if __name__ == '__main__':
    unittest.main()


class ExactReadBoundsTest(unittest.TestCase):
    def _secs(self):
        return [{'name': '.text', 'type': 1, 'flags': 6, 'address': 0x1000, 'offset': 0, 'size': 0x100}]

    def test_read_va_rejects_nonpositive_and_truncated_ranges(self):
        data = bytes(range(256))
        with mock.patch.object(packet, 'sections', return_value=self._secs()):
            self.assertEqual(packet.read_va(data, 0x1000, 4), b'\x00\x01\x02\x03')
            for va, size in [(0x1000, -1), (0x1000, 0), (-1, 4), (0x10f0, 0x20)]:
                with self.subTest(va=va, size=size), self.assertRaises(ValueError):
                    packet.read_va(data, va, size)
            with self.assertRaises(ValueError):
                packet.fixed(data, 0x1000, '')
            with self.assertRaises(ValueError):
                packet.fixed(data, 0x1000, '00 01')
            packet.fixed(data, 0x1000, '00010203')

    def test_rip_and_lea_bounds(self):
        data = bytes(range(256))
        with mock.patch.object(packet, 'sections', return_value=self._secs()):
            with self.assertRaises(ValueError):
                packet.rip_target(data, 0x1000, b'', 4)
            with self.assertRaises(ValueError):
                packet.rip_target(data, 0x1000, b'\x00\x01', 3)
        self.assertIsNone(packet.lea_rdi(b'\x48\x8d\x7d\x08', -4))
        self.assertIsNone(packet.lea_rdi(b'\x48\x8d\x7d\x08', 10))
        self.assertEqual(packet.lea_rdi(b'\x48\x8d\x7d\x08', 0), (8, False))

    def test_frame_and_render_exactness(self):
        with self.assertRaises(ValueError):
            packet.frame_starts([{'start': True, 'end': 0x2000}])
        with self.assertRaises(ValueError):
            packet.frame_starts([{'start': 0, 'end': 100}, {'start': 50, 'end': 150}])
        frame = packet.frame_starts([{'start': 0, 'end': 100}])
        self.assertEqual(frame(10), (0, 100))
        with self.assertRaises(ValueError):
            packet.render({'a': 1.5})
        self.assertIn(b'"a": 1', packet.render({'a': 1}))


class BindExactTypeControls(unittest.TestCase):
    def test_bind_exact(self):
        class FdesList(list):
            pass
        self.assertEqual(packet.frame_starts([{'start': 0, 'end': 16}])(5), (0, 16))
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        for fn, args in ((packet.bind, (bytearray(64), [])),
                         (packet.bind, (bytes(64), FdesList())),
                         (packet.bind, (bytes(64), ()))) :
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)
