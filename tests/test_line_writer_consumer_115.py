"""Node #115 hourly mempool_txs writer consumer. Mutations stay in a copied image."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import line_writer_consumer_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-line-writer-consumer-115/evidence.json'


class LineWriterConsumerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_census(self):
        c = self.result['census']
        self.assertEqual(c['spawner_callers'], [['0x2af5b03', '0x2af45f0'], ['0x2cc281f', '0x2cc1120']])
        self.assertEqual(c['write_callers'], ['0x5a88864'])
        self.assertEqual(c['poll_writer_reads'], ['0x5a887cc', '0x5a887fc'])
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

    def test_record_fields(self):
        self.assertEqual([f[0] for f in self.result['record']['fields']], ['tx_hash', 'signed_actions'])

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

    def test_task_name_rejected(self):
        # nv_stream_forward_client_blocks -> ...blockS
        self._rejects(self._patch(0x93b982 + 30, b'S'))

    def test_future_size_rejected(self):
        # vtable B size 0x2d80 -> 0x2d88
        self._rejects(self._patch(0x64b91a8 + 8, struct.pack('<Q', 0x2d88)))

    def test_struct_copy_length_rejected(self):
        # mov edx, 0x118 -> 0x110
        self._rejects(self._patch(0x5a81fb8 + 1, b'\x10'))

    def test_writer_offset_rejected(self):
        # cmp [rbx+0x18], rax -> [rbx+0x20]
        self._rejects(self._patch(0x5a887cc + 3, b'\x20'))

    def test_line_separator_rejected(self):
        # ',' -> ';'
        self._rejects(self._patch(0x50e67e5 + 3, b'\x3b'))

    def test_field_name_rejected(self):
        # tx_hash -> tx_hasH
        self._rejects(self._patch(0x93b509 + 6, b'H'))

    def test_flush_byte_rejected(self):
        # cmp byte [r14+0xaa], 0 -> [r14+0xab]
        self._rejects(self._patch(0x4e3ec2c + 3, b'\xab'))

    def test_location_line_rejected(self):
        # base/src/lu.rs:148 -> 149
        self._rejects(self._patch(packet.LOCATION[0] + 16, struct.pack('<I', 149)))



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
        class Real(float):
            pass
        class Buf(bytearray):
            pass
        self.assertEqual(packet.render({'b': 1, 'a': 2}), b'{\n  "a": 2,\n  "b": 1\n}\n')
        _frame = packet.frame_of([{'start': 0x1000, 'end': 0x1010}])
        self.assertEqual(_frame(0x1008), (0x1000, 0x1010))
        for fn, args in ((packet.read_va, (Blob(b''), 0, 0)),
                         (packet.read_va, (b'', Va(0), 0)),
                         (packet.read_va, (b'', 0, Va(0))),
                         (packet.rip_target, (Blob(b''), 0, b'', 0)),
                         (packet.rip_target, (b'', Va(0), b'', 0)),
                         (packet.rip_target, (b'', 0, Blob(b''), 0)),
                         (packet.rip_target, (b'', 0, b'', Va(0))),
                         (packet.relative_relocations, (Blob(b''),)),
                         (packet.text, (bytearray(b''),)),
                         (packet.callers, (Blob(b''), 0)),
                         (packet.callers, (b'', Va(0))),
                         (packet.callers, (b'', 0, Va(0))),
                         (packet.frame_of, (Keys([]),)),
                         (packet.pattern_sites, (Blob(b''), 0, 0, b'')),
                         (packet.pattern_sites, (b'', Va(0), 0, b'')),
                         (packet.pattern_sites, (b'', 0, Va(0), b'')),
                         (packet.pattern_sites, (b'', 0, 0, Blob(b''))),
                         (packet.bind, (Blob(b''), [])),
                         (packet.bind, (b'', Keys([]))),
                         (packet.render, (Map(),))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)


    def test_respelled_fde_fields_refuse(self):
        # A str-subclass key hash-equal to 'start'/'end' in an
        # fde record supplied that field to frame_of() through
        # dict lookup. Exact stored keys behave the same, and
        # a non-candidate record's respelled 'end' stays unread.
        class Resp(str):
            pass

        def respell(record, field):
            record = dict(record)
            record[Resp(field)] = record.pop(field)
            return record

        good = [{'start': 0x1000, 'end': 0x1010}, {'start': 0x9000, 'end': 0xA000}]
        self.assertEqual(packet.frame_of(good)(0x1008), (0x1000, 0x1010))
        with self.assertRaises(ValueError):
            packet.frame_of([respell(good[0], 'start'), good[1]])
        with self.assertRaises(ValueError):
            packet.frame_of([respell(good[0], 'end'), good[1]])(0x1008)
        self.assertEqual(packet.frame_of([good[0], respell(good[1], 'end')])(0x1008),
                         (0x1000, 0x1010))


class LineWriterConsumerRenderExactTest(unittest.TestCase):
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



class DeletedModuleFieldTests(unittest.TestCase):
    def test_deleted_module_fields_refused(self):
        cases = [('sections', lambda: packet.text(b'')), ('struct', lambda: packet.rip_target(b'', 0, b'', 0)), ('json', lambda: packet.render({})), ('bisect', lambda: packet.frame_of([]))]
        for field, call in cases:
            saved = getattr(packet, field)
            delattr(packet, field)
            try:
                with self.assertRaisesRegex(ValueError, 'missing field'):
                    call()
            finally:
                setattr(packet, field, saved)

if __name__ == '__main__':
    unittest.main()
