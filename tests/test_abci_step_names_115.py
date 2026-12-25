"""Node #115 block-step name bytes and their one host. Mutations stay in a copied image."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
import abci_step_names_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-abci-step-names-115/evidence.json'


class AbciStepNames115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_six_names_one_load_one_host(self):
        self.assertEqual([row['name'] for row in self.result['tags']], [
            'RecoveredSignerToUser', 'BeginBlock', 'DeliverSignedActions',
            'EndBlock', 'Commit', 'RespHashCheck'])
        self.assertEqual([row['length'] for row in self.result['tags']], [21, 10, 20, 8, 6, 13])
        self.assertEqual(self.result['packed_names'],
                         'RecoveredSignerToUserBeginBlockDeliverSignedActionsCommitRespHashCheck')
        self.assertEqual(self.result['pointer_load_site_va'], '0x4da7fd1')
        self.assertEqual(self.result['host']['fde'], {'start_va': '0x4da7e20', 'end_va': '0x4da81a5'})
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

    def test_host_constants_and_format(self):
        host = self.result['host']
        self.assertEqual({k: v['value'] for k, v in host['tag_constants'].items()},
                         {'1': 0.03, '2': 0.32, '3': 0.05, '4': 0.01, '5': 0.01})
        self.assertEqual(host['tag0']['table'].count(0.15), 10)
        self.assertEqual(host['tag0']['table'].count(0.08), 13)
        self.assertEqual(host['tag0']['fallback'], 0.08)
        self.assertEqual([a.get('bytes') for a in host['format']['arguments']], ['seq_task', 'l1', None])
        self.assertEqual(host['format']['template_bytes'], 'c0012fc0012fc000')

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

    def test_name_byte_rejected(self):
        self._rejects(self._patch(0x7c6fce, b'S'))

    def test_endblock_terminator_rejected(self):
        self._rejects(self._patch(0x4599d8 + 8, b'X'))

    def test_length_immediate_rejected(self):
        # Commit is the second arm in the body; its length byte is at start+0x2b+8.
        self._rejects(self._patch(packet.START + 0x2b + 8, b'\x05'))

    def test_writer_table_target_rejected(self):
        _, raw = packet.read_va(self.data, packet.TABLE, 4)
        self._rejects(self._patch(packet.TABLE, struct.pack('<i', struct.unpack('<i', raw)[0] + 1)))

    def test_host_table_target_rejected(self):
        _, raw = packet.read_va(self.data, packet.HOST_TABLE + 8, 4)
        rel = struct.unpack('<i', raw)[0]
        self._rejects(self._patch(packet.HOST_TABLE + 8, struct.pack('<i', rel + 13)))

    def test_host_constant_instruction_rejected(self):
        # DeliverSignedActions arm: change the low displacement byte.
        self._rejects(self._patch(0x4da7ec3 + 4, b'\xd6'))

    def test_format_template_operand_rejected(self):
        self._rejects(self._patch(packet.FORMAT_SITE + 80, b'\x64'))

    def test_extra_pointer_load_rejected(self):
        # Copy the real load instruction into a padding run inside .text.
        pad = packet.END
        _, run = packet.read_va(self.data, pad, 7)
        self.assertEqual(run, b'\xcc' * 7)
        disp = packet.POINTER_SLOT - (pad + 7)
        self._rejects(self._patch(pad, b'\x48\x8b\x05' + struct.pack('<i', disp)))



class ExactTypeControls(unittest.TestCase):
    def test_read_rip_and_slot_loads_require_exact_types(self):
        import struct
        from unittest import mock
        class ExactInt(int):
            pass
        data = b'12345678' + b'\xff\x15' + struct.pack('<i', 0x100 - 14)
        secs = [{'type': 1, 'address': 0, 'size': len(data), 'offset': 0, 'name': '.text'}]
        with mock.patch.object(packet, 'sections', lambda data: secs):
            self.assertEqual(packet.read_va(data, 0, 8), (0, b'12345678'))
            for args in ((bytearray(data), 0, 8), (data, ExactInt(0), 8), (data, 0, ExactInt(8))):
                with self.assertRaises(ValueError):
                    packet.read_va(*args)
            self.assertEqual(packet.text_slot_loads(data, 0x100), [8])
            for args in ((bytearray(data), 0x100), (data, float(0x100))):
                with self.assertRaises(ValueError):
                    packet.text_slot_loads(*args)
        body = b'\xff\x25' + struct.pack('<i', 10)
        self.assertEqual(packet.rip_target(body, 0x1000, 0, b'\xff\x25', 6), 0x1010)
        for args in ((bytearray(body), 0x1000, 0, b'\xff\x25', 6),
                     (body, float(0x1000), 0, b'\xff\x25', 6),
                     (body, 0x1000, False, b'\xff\x25', 6),
                     (body, 0x1000, 0, bytearray(b'\xff\x25'), 6),
                     (body, 0x1000, 0, b'\xff\x25', 6.0)):
            with self.assertRaises(ValueError):
                packet.rip_target(*args)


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

    def test_rip_target_refuses_aliased_offsets(self):
        body = b'\xff\x15' + struct.pack('<i', 10) + b'\x90' * 10
        self.assertEqual(packet.rip_target(body, 0x1000, 0, b'\xff\x15', 6), 0x1000 + 6 + 10)
        for args in ((body, 0x1000, -16, b'\xff\x15', 6), (b'\xff\x15\x0a', 0x1000, 0, b'\xff\x15', 6),
                     (body, 0x1000, 0, b'\xff\x15', 5), (body, -0x1000, 0, b'\xff\x15', 6)):
            with self.assertRaises(ValueError):
                packet.rip_target(*args)

    def test_read_and_census_refuse_short_input(self):
        with self._patch_sections(self.SECTIONS):
            with self.assertRaises(ValueError):
                packet.read_va(self._data(), 0x100010, -1)
        dup = self.SECTIONS + [{'name': '.text', 'type': 1, 'address': 0x400000, 'offset': 0xD000, 'size': 0x100}]
        with self._patch_sections(dup):
            with self.assertRaises(ValueError):
                packet.text_slot_loads(self._data(), 0x100000)

    def test_binders_validate_reached_fde_records(self):
        with self.assertRaises(ValueError):
            packet.bind_writer(b'xx', [{'end': 1}])
        with self.assertRaises(ValueError):
            packet.bind_host(b'xx', [{'start': 0x1000}])

    def test_render_rejects_fabricated_values(self):
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        for bad in ({'a': b'x'}, {1: 'a'}, {'a': float('nan')}, {'a': [{'b': b'x'}]}):
            with self.assertRaises(ValueError):
                packet.render(bad)

    def test_render_refuses_non_dict(self):
        with self.assertRaises(ValueError):
            packet.render([1])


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


class AbciStepNamesSurrogateRenderTest(unittest.TestCase):
    def test_render_refuses_surrogate_text(self):
        # Exact str keys/values were accepted without a UTF-8
        # check, so a lone surrogate rendered as the invalid
        # JSON escape for U+D800 instead of refusing.
        self.assertEqual(packet.render({'a': 'x'}), b'{\n  "a": "x"\n}\n')
        for bad in ({'a': '\ud800'}, {'\ud800': 1}, {'a': ['\udfff']}):
            with self.assertRaises(ValueError):
                packet.render(bad)


class Surrogate0915Test(unittest.TestCase):
    def test_refuses_malformed_input_0915(self):
        # Malformed input passed unchecked, so the outcome carried
        # text that cannot be written as UTF-8 (or died raw)
        # instead of refusing the input itself.
        with self.assertRaisesRegex(ValueError, "generate"):
            packet.generate(binary=Path('\ud800'))
        with self.assertRaisesRegex(ValueError, "generate"):
            packet.generate(output=Path('\ud800'))
        with self.assertRaisesRegex(ValueError, "generate"):
            packet.generate(binary='\ud800')
        with self.assertRaisesRegex(ValueError, "generate"):
            packet.generate(output='')
        with self.assertRaisesRegex(ValueError, "main"):
            packet.main(['\ud800'])
        with self.assertRaisesRegex(ValueError, "main"):
            packet.main(['--out', '\ud800'])
        with self.assertRaisesRegex(ValueError, "main"):
            packet.main('--out')
        with self.assertRaises(SystemExit) as _help:
            packet.main(['--help'])
        self.assertEqual(_help.exception.code, 0)
        self.assertEqual(packet.render({"a": 1}), b'{\n  "a": 1\n}\n')
if __name__ == '__main__':
    unittest.main()
