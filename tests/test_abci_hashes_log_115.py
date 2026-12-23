"""Node #115 abci_hashes line record. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import abci_hashes_log_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-abci-hashes-log-115/evidence.json'


class AbciHashesLogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_bindings(self):
        self.assertEqual(self.result['calls'], {'0x548d9e9': '0x548d8c0', '0x548dbf9': '0x548dad0'})
        self.assertIn('"exchange_abci_hash"', self.result['line']['format'])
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

    def test_field_name_rejected(self):
        # exchange_abci_hash -> exchange_abci_hasH
        self._rejects(self._patch(0x924eea + 17, b'H'))

    def test_height_source_rejected(self):
        # mov rax, [r15+0x28] -> [r15+0x20] in step A
        self._rejects(self._patch(0x548dbc7 + 3, b'\x20'))

    def test_tree_slot_rejected(self):
        # mov [rsp+0x48], r12 -> [rsp+0x40] in step B
        self._rejects(self._patch(0x548d9d5 + 4, b'\x40'))

    def test_digest_value_offset_rejected(self):
        # lea rcx, [rbx+0x10] -> [rbx+0x18]
        self._rejects(self._patch(0x537d641 + 3, b'\x18'))

    def test_node_tag_rejected(self):
        # cmp byte [rdx], 1 -> 2
        self._rejects(self._patch(0x506d58c + 2, b'\x02'))

    def test_leaf_hex_length_rejected(self):
        # mov ecx, 0x20 -> 0x14 in the leaf writer
        self._rejects(self._patch(0x506d5d6 + 1, b'\x14'))

    def test_line_call_rejected(self):
        # retarget the step A call of the line function
        self._rejects(self._patch(0x548dbf9 + 1, b'\x00\x00\x00\x00'))

    def test_flush_gate_rejected(self):
        # cmp byte [r14+0xaa] -> [r14+0xab]
        self._rejects(self._patch(0x4e3a8f6 + 3, b'\xab'))



class ExactTypeControls(unittest.TestCase):
    def test_bind_and_render_require_exact_types(self):
        from unittest import mock
        class ResultDict(dict):
            pass
        refs = {va: target for va, prefix, length, target in packet.REFERENCES}
        calls = {packet.LINE: [0x548d9e9, 0x548dbf9],
                 packet.SERIALISE: [0x4e3a8dc], packet.RECORD: [0x50e600e],
                 packet.TREE_FIELD: [0x537d67b]}
        frames = {0x548d9e9: packet.STEP_B, 0x548dbf9: packet.STEP_A}
        with mock.patch.object(packet, 'fixed', lambda *a: None), \
                mock.patch.object(packet, 'rip_target', lambda data, va, prefix, length: refs[va]), \
                mock.patch.object(packet, 'relative_relocations', lambda data: dict(packet.RELOCATIONS)), \
                mock.patch.object(packet, 'read_va', lambda data, va, n: packet.STRINGS[va]), \
                mock.patch.object(packet, 'direct_calls', lambda data, target: calls[target]), \
                mock.patch.object(packet, 'frame', lambda fdes, va: frames[va]):
            result = packet.bind(b'xx', [])
            self.assertEqual(result['calls'], {'0x548d9e9': hex(packet.STEP_B),
                                               '0x548dbf9': hex(packet.STEP_A)})
            with self.assertRaises(ValueError):
                packet.bind(bytearray(b'xx'), [])
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaises(ValueError):
            packet.render(ResultDict(a=1))



class ExactTypeControls_pr12607(unittest.TestCase):
    def test_bind_and_render_require_exact_types(self):
        from unittest import mock
        class ResultDict(dict):
            pass
        class FdesList(list):
            pass
        refs = {va: target for va, prefix, length, target in packet.REFERENCES}
        calls = {packet.LINE: [0x548d9e9, 0x548dbf9],
                 packet.SERIALISE: [0x4e3a8dc], packet.RECORD: [0x50e600e],
                 packet.TREE_FIELD: [0x537d67b]}
        frames = {0x548d9e9: packet.STEP_B, 0x548dbf9: packet.STEP_A}
        with mock.patch.object(packet, 'fixed', lambda *a: None), \
                mock.patch.object(packet, 'rip_target', lambda data, va, prefix, length: refs[va]), \
                mock.patch.object(packet, 'relative_relocations', lambda data: dict(packet.RELOCATIONS)), \
                mock.patch.object(packet, 'read_va', lambda data, va, n: packet.STRINGS[va]), \
                mock.patch.object(packet, 'direct_calls', lambda data, target: calls[target]), \
                mock.patch.object(packet, 'frame', lambda fdes, va: frames[va]):
            result = packet.bind(b'xx', [])
            self.assertEqual(result['calls'], {'0x548d9e9': hex(packet.STEP_B),
                                               '0x548dbf9': hex(packet.STEP_A)})
            with self.assertRaises(ValueError):
                packet.bind(bytearray(b'xx'), [])
            with self.assertRaises(ValueError):
                packet.bind(b'xx', FdesList())
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaises(ValueError):
            packet.render(ResultDict(a=1))


from unittest import mock


class TruncatedInputRegressionTests(unittest.TestCase):
    def _bind(self, fdes):
        refs = {va: t for va, p, l, t in packet.REFERENCES}
        calls = {packet.LINE: [0x548D9E9, 0x548DBF9], packet.SERIALISE: [0x4E3A8DC],
                 packet.RECORD: [0x50E600E], packet.TREE_FIELD: [0x537D67B]}
        with mock.patch.object(packet, 'fixed', lambda *a: None), \
                mock.patch.object(packet, 'rip_target', lambda d, va, p, l: refs[va]), \
                mock.patch.object(packet, 'relative_relocations', lambda d: dict(packet.RELOCATIONS)), \
                mock.patch.object(packet, 'read_va', lambda d, va, n: packet.STRINGS[va]), \
                mock.patch.object(packet, 'direct_calls', lambda d, t: calls[t]):
            return packet.bind(b'xx', fdes)

    def test_bind_validates_reached_fde_records(self):
        good = [{'start': packet.STEP_B, 'end': packet.STEP_A},
                {'start': packet.STEP_A, 'end': packet.STEP_A + 0x1000}]
        self.assertEqual(self._bind(good)['calls'], {'0x548d9e9': '0x548d8c0', '0x548dbf9': '0x548dad0'})
        self.assertEqual(self._bind(good + [{'start': 0x9000000}])['calls'],
                         {'0x548d9e9': '0x548d8c0', '0x548dbf9': '0x548dad0'})
        for bad in ([{'end': 1}] + good,
                    [{'start': float(packet.STEP_B), 'end': packet.STEP_B + 0x1000}] + good[1:], None):
            with self.assertRaises(ValueError):
                self._bind(bad)

    def test_respelled_fde_fields_refuse(self):
        # A str-subclass key hash-equal to 'start'/'end' in an
        # fde record supplied that field to bind() through dict
        # lookup. Exact stored keys behave the same, and an
        # unreached record's respelled 'end' stays unread.
        class Resp(str):
            pass

        def respell(record, field):
            record = dict(record)
            record[Resp(field)] = record.pop(field)
            return record

        good = [{'start': packet.STEP_B, 'end': packet.STEP_A},
                {'start': packet.STEP_A, 'end': packet.STEP_A + 0x1000}]
        self.assertEqual(self._bind(good)['calls'], {'0x548d9e9': '0x548d8c0', '0x548dbf9': '0x548dad0'})
        with self.assertRaises(ValueError):
            self._bind([respell(good[0], 'start')] + good[1:])
        with self.assertRaises(ValueError):
            self._bind([respell(good[0], 'end')] + good[1:])
        self.assertEqual(self._bind(good + [{'start': 0x9000000, Resp('end'): 0x9001000}])['calls'],
                         {'0x548d9e9': '0x548d8c0', '0x548dbf9': '0x548dad0'})

    def test_render_rejects_fabricated_values(self):
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        for bad in ({'a': b'x'}, {1: 'a'}, {'a': 1.5}, {'a': [{'b': b'x'}]}):
            with self.assertRaises(ValueError):
                packet.render(bad)


class AbciHashesLogRenderCycleTest(unittest.TestCase):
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


class AbciHashesLogSurrogateRenderTest(unittest.TestCase):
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
