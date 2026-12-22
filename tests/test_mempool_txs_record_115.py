"""Node #115 global extra-flush byte and the mempool_txs record. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import mempool_txs_record_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-mempool-txs-record-115/evidence.json'


class MempoolTxsRecordTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_global_census(self):
        g = self.result['global_byte']
        self.assertEqual((g['slot_loads'], g['reads_movzx_byte'], g['read_functions']), (101, 100, 88))
        self.assertEqual(g['writes'], ['0x51cf3e0 slot load, 0x51cf3e7 mov byte [rsi], 1'])
        self.assertEqual(self.result['setter']['calls'], ['0x2aec025', '0x2cb7645'])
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

    def test_setter_field_rejected(self):
        # cmp byte [rsi+0x20], 0 -> [rsi+0x21]
        self._rejects(self._patch(0x51cf3da + 2, b'\x21'))

    def test_setter_value_rejected(self):
        # mov byte [rsi], 1 -> 0
        self._rejects(self._patch(0x51cf3e7 + 2, b'\x00'))

    def test_panic_text_rejected(self):
        # batch_by_block -> batch_by_blocK
        self._rejects(self._patch(packet.PANIC[0] + 29, b'K'))

    def test_message_offset_rejected(self):
        # mov r15, [rbx+0x2d68] -> [rbx+0x2d60]
        self._rejects(self._patch(0x5a886a4 + 3, b'\x60'))

    def test_input_length_rejected(self):
        # mov rdx, [r15+0x20] -> [r15+0x28]
        self._rejects(self._patch(0x5a886b7 + 3, b'\x28'))

    def test_sponge_rate_rejected(self):
        # 0x88 -> 0x48
        self._rejects(self._patch(0x5a88746 + 8, b'\x48'))

    def test_ok_tag_rejected(self):
        # cmp word [rsp+0x5c0], 0x1a2 -> 0x1a3
        self._rejects(self._patch(0x5a887ec + 8, b'\xa3'))

    def test_item_size_rejected(self):
        # imul rsi, r14, 0x168 -> 0x170
        self._rejects(self._patch(0x5a8887a + 3, b'\x70'))

    def test_extra_global_writer_rejected(self):
        # turn one read (movzx eax, byte [rax]) into a store shape
        self._rejects(self._patch(0x4e3ec3d, b'\xc6\x06\x01'))



class ExactTypeControls(unittest.TestCase):
    def test_read_fixed_rip_reloc_text_slot_frame_load_bind_render_exact(self):
        import struct
        from unittest import mock
        class Slot(int):
            pass
        class Expect(str):
            pass
        class ResultDict(dict):
            pass
        raw = bytearray(200)
        raw[0:6] = b'\xff\x15' + struct.pack('<i', 0x200 - 6)
        raw[16:26] = b'\x48\x8b\x05' + struct.pack('<i', 0x208 - 23) + b'\x90\x90\x90'
        raw[64:88] = struct.pack('<QQq', 0x300, 8, 0x400)
        data = bytes(raw)
        secs = [{'type': 1, 'address': 0, 'size': len(data), 'offset': 0, 'name': '.text'},
                {'type': 4, 'address': 0x1000, 'size': 24, 'offset': 64, 'name': '.rela'}]
        with mock.patch.object(packet, 'sections', lambda data: secs):
            self.assertEqual(packet.read_va(data, 0, 2), b'\xff\x15')
            packet.fixed(data, 0, 'ff15')
            self.assertEqual(packet.rip_target(data, 0, b'\xff\x15', 6), 0x200)
            self.assertEqual(packet.relative_relocations(data), {0x300: 0x400})
            self.assertEqual(packet.text(data), (0, data))
            self.assertEqual(packet.slot_calls(data, 0x200), [0])
            frame = packet.frame_starts([{'start': 0, 'end': 16}])
            self.assertEqual(frame(5), (0, 16))
            self.assertEqual(packet.slot_loads(data, 0x208), [(16, b'\x90\x90\x90')])
            for fn, args in ((packet.read_va, (bytearray(data), 0, 2)),
                             (packet.read_va, (data, True, 2)),
                             (packet.read_va, (data, 0, True)),
                             (packet.fixed, (bytearray(data), 0, 'ff15')),
                             (packet.fixed, (data, 0.0, 'ff15')),
                             (packet.fixed, (data, 0, Expect('ff15'))),
                             (packet.rip_target, (bytearray(data), 0, b'\xff\x15', 6)),
                             (packet.rip_target, (data, 0.0, b'\xff\x15', 6)),
                             (packet.rip_target, (data, 0, bytearray(b'\xff\x15'), 6)),
                             (packet.rip_target, (data, 0, b'\xff\x15', True)),
                             (packet.relative_relocations, (bytearray(data),)),
                             (packet.text, (bytearray(data),)),
                             (packet.slot_calls, (bytearray(data), 0x200)),
                             (packet.slot_calls, (data, float(0x200))),
                             (packet.frame_starts, (({'start': 0, 'end': 16},),)),
                             (frame, (5.0,)),
                             (packet.slot_loads, (bytearray(data), 0x208)),
                             (packet.slot_loads, (data, Slot(0x208)))):
                with self.assertRaises(ValueError):
                    fn(*args)
        for args in ((bytearray(data), []), (data, ())):
            with self.assertRaises(ValueError):
                packet.bind(*args)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaises(ValueError):
            packet.render(ResultDict(a=1))


class FrameEntryExactTypeControls(unittest.TestCase):
    def test_frame_starts_entries_exact(self):
        class EntryDict(dict):
            pass
        self.assertEqual(packet.frame_starts([{'start': 0, 'end': 16}])(5), (0, 16))
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        for fdes in ([EntryDict(start=0, end=16)],
                     [{'start': True, 'end': 16}],
                     [{'start': 0, 'end': True}]):
            with self.assertRaisesRegex(ValueError, 'exact'):
                packet.frame_starts(fdes)


class MempoolTxsRecordRenderExactTest(unittest.TestCase):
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
