"""Node #115 abci layout selection. Mutations stay in a copied image."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import abci_layout_selection_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-abci-layout-selection-115/evidence.json'


class AbciLayoutSelectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_both_paths_in_one_function(self):
        sel = self.result['select_0x5a6bfb0']
        self.assertIn('0x5a6c16a', sel['b_path'])
        self.assertIn('0x5a0901f', sel['a_path'])
        self.assertEqual(self.result['step_callers']['0x5a07ec0'], ['0x5a05fc9', '0x5a0901f'])
        self.assertEqual(self.result['step_callers']['0x5a08720'], ['0x5a077e1', '0x5a6c16a'])
        self.assertEqual(self.result['step_callers']['0x56185e0'], ['0x54439ad', '0x59ec2a8'])
        self.assertFalse(self.result['gates_changed'])

    def test_twins_differ_only_in_rip_fields(self):
        twins = self.result['twin_callees']
        self.assertEqual(twins['differing_byte_offsets'], [36, 37, 76, 77, 116])
        self.assertEqual([t for _, t in twins['rip_fields']], ['0x64e6480', '0x64df508', '0x64e6488'])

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

    def test_poller_flag_byte_rejected(self):
        # movzx edx, byte [r12+0x2a1a] -> [r12+0x2a1b]
        self._rejects(self._patch(0x2aec3e0 + 5, b'\x1b'))

    def test_b_step_call_rejected(self):
        # call 0x5a08720 -> call 0x5a07ec0
        self._rejects(self._patch(0x5a6c16a + 1, struct.pack('<i', 0x5a07ec0 - (0x5a6c16a + 5))))

    def test_a_box_offset_rejected(self):
        # mov [rsp+0x1660], rbx -> [rsp+0x1668]
        self._rejects(self._patch(0x5a6c39c + 4, b'\x68'))

    def test_flag_store_rejected(self):
        # mov byte [rsp+0x5939], 1 -> 0
        self._rejects(self._patch(0x5a6c5e0 + 7, b'\x00'))

    def test_wrapper_box_load_rejected(self):
        # mov r14, [rsi+0x420] -> [rsi+0x428]
        self._rejects(self._patch(0x5a08f92 + 3, b'\x28'))

    def test_dispatcher_add_rejected(self):
        # add rbx, 0xb9b -> 0xb9c
        self._rejects(self._patch(0x5395f86 + 3, b'\x9c'))

    def test_twin_ecx_write_rejected(self):
        # mov ecx, ebp -> mov edx, ebp in the A twin
        self._rejects(self._patch(0x5490560, b'\x89\xea'))

    def test_twin_body_rejected(self):
        # change a non-displacement byte in the B twin (cmp r12, 2 -> 3)
        self._rejects(self._patch(0x5490602 + 3, b'\x03'))


class ExactCallTargetTest(unittest.TestCase):
    def test_call_target_requires_exact_int_va_and_exact_kind(self):
        from unittest import mock
        class FakeVa(int):
            def __radd__(self, other):
                return 999999
        class FakeKind(str):
            def __eq__(self, other):
                return True
        with mock.patch.object(packet, 'read_va',
                               return_value=bytes.fromhex('ff150a000000')):
            with self.assertRaises(ValueError):
                packet.call_target(b'', 4096.0, 'slot')
            with self.assertRaises(ValueError):
                packet.call_target(b'', FakeVa(0x1000), 'slot')
            with self.assertRaises(ValueError):
                packet.call_target(b'', 0x1000, FakeKind('rel'))
            with self.assertRaises(ValueError):
                packet.call_target(b'', 0x1000, 'solt')
            self.assertEqual(packet.call_target(b'', 0x1000, 'slot'), 0x1000 + 6 + 10)
        with mock.patch.object(packet, 'read_va',
                               return_value=bytes.fromhex('e8f6ffffff')):
            self.assertEqual(packet.call_target(b'', 0x1000, 'rel'), 0x1000 + 5 - 10)



from unittest import mock


class TruncatedInputRegressionTests(unittest.TestCase):
    def test_call_target_refuses_short_reads(self):
        with mock.patch.object(packet, 'read_va', return_value=bytes.fromhex('ff150a000000')):
            self.assertEqual(packet.call_target(b'', 0x1000, 'slot'), 0x1000 + 6 + 10)
            with self.assertRaises(ValueError):
                packet.call_target(bytearray(b''), 0x1000, 'slot')
        for raw, kind in ((b'\xff\x15\x0a', 'slot'), (b'\xe8\xf6', 'rel'), (b'', 'rel')):
            with mock.patch.object(packet, 'read_va', return_value=raw):
                with self.assertRaises(ValueError):
                    packet.call_target(b'', 0x1000, kind)

    def test_relative_relocations_refuses_truncated_sections(self):
        rela25 = [{'name': '.rela.dyn', 'type': 4, 'address': 0x300000, 'offset': 0, 'size': 25}]
        with mock.patch.object(packet, 'sections', lambda data: rela25):
            with self.assertRaises(ValueError):
                packet.relative_relocations(b'\x00' * 25)
        rela48 = [{'name': '.rela.dyn', 'type': 4, 'address': 0x300000, 'offset': 0, 'size': 48}]
        with mock.patch.object(packet, 'sections', lambda data: rela48):
            with self.assertRaises(ValueError):
                packet.relative_relocations(b'\x00' * 24)

    def test_twin_diff_and_fixed_refuse_short_input(self):
        with mock.patch.object(packet, 'read_va', lambda d, va, n: b'\x55\x41'):
            with self.assertRaises(ValueError):
                packet.twin_diff(b'xx')
        with mock.patch.object(packet, 'read_va', lambda d, va, n: b'\x90' * n):
            with self.assertRaises(ValueError):
                packet.fixed(b'xx', 0x1000, '')

    def _bind(self, fdes):
        census = {t: list(v) for t, v in packet.CENSUS.items()}
        with mock.patch.object(packet, 'fixed', lambda *a: None), \
                mock.patch.object(packet, 'call_target', lambda d, va, k: packet.CALLS[va][1]), \
                mock.patch.object(packet, 'relative_relocations', lambda d: {packet.SELECT_SLOT: packet.SELECT}), \
                mock.patch.object(packet, 'direct_calls', lambda d, t: census[t]), \
                mock.patch.object(packet, 'twin_diff', lambda d: ([2], [(0x24, 0x1000)])):
            return packet.bind(b'xx', fdes)

    def test_bind_validates_endpoint_fde_records(self):
        good = [{'start': packet.SELECT, 'end': 0x5A6C8EC}, {'start': packet.A_WRAP, 'end': 0x5A090C2}]
        self.assertEqual(self._bind(good)['task'], 'RE-008')
        # An end on a non-endpoint record is never read by the binder.
        self.assertEqual(self._bind(good + [{'start': 0x600000}])['task'], 'RE-008')
        for bad in ([{'end': 1}] + good,
                    [{'start': float(packet.SELECT), 'end': 0x5A6C8EC}, good[1]], None):
            with self.assertRaises(ValueError):
                self._bind(bad)

    def test_respelled_fde_fields_refuse(self):
        # A str-subclass key hash-equal to 'start'/'end' in an
        # fde record supplied that field to bind() through dict
        # lookup. Exact stored keys behave the same.
        class Resp(str):
            pass

        def respell(record, field):
            record = dict(record)
            record[Resp(field)] = record.pop(field)
            return record

        good = [{'start': packet.SELECT, 'end': 0x5A6C8EC}, {'start': packet.A_WRAP, 'end': 0x5A090C2}]
        self.assertEqual(self._bind(good)['task'], 'RE-008')
        with self.assertRaises(ValueError):
            self._bind([respell(good[0], 'start'), good[1]])
        with self.assertRaises(ValueError):
            self._bind([respell(good[0], 'end'), good[1]])

    def test_render_rejects_fabricated_values(self):
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        for bad in ({'a': b'x'}, {1: 'a'}, {'a': 1.5}, {'a': [{'b': b'x'}]}):
            with self.assertRaises(ValueError):
                packet.render(bad)

    def test_render_refuses_non_dict(self):
        with self.assertRaises(ValueError):
            packet.render([1])


class AbciLayoutSelectionRenderCycleTest(unittest.TestCase):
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


class AbciLayoutSelectionSurrogateJsonTest(unittest.TestCase):
    def test_json_refuses_surrogate_text(self):
        # Exact str keys/values were accepted without a UTF-8
        # check, so a lone surrogate rendered as the invalid
        # JSON escape for U+D800 instead of refusing.
        self.assertEqual(packet.render({'a': 'x'}), b'{\n  "a": "x"\n}\n')
        for bad in ({'a': '\ud800'}, {'\ud800': 1}, {'a': ['\udfff']}):
            with self.assertRaises(ValueError):
                packet.render(bad)


if __name__ == '__main__':
    unittest.main()
