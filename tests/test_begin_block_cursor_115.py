"""Node #115 begin_block A cursor loop. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import begin_block_cursor_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-begin-block-cursor-115/evidence.json'


class BeginBlockCursorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_shape(self):
        self.assertEqual(self.result['function'], '0x54b66b0')
        self.assertEqual(self.result['call_census'], {'0x4dcdfc0': 2, '0x4dce210': 2, '0x5582180': 4})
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

    def test_limit_field_rejected(self):
        # mov rax, [rax+0x4270] -> [rax+0x4278]
        self._rejects(self._patch(0x54bff42 + 3, b'\x78'))

    def test_cursor_tag_rejected(self):
        # cmp byte [r15+0x42b0], 1 -> 2
        self._rejects(self._patch(0x54bfe17 + 7, b'\x02'))

    def test_map_offset_rejected(self):
        # lea rbx, [r15+0x6f8] -> +0x6f0
        self._rejects(self._patch(0x54bfe09 + 3, b'\xf0'))

    def test_decrement_rejected(self):
        # dec rax -> inc rax
        self._rejects(self._patch(0x54c0013 + 2, b'\xc0'))

    def test_record_kind_rejected(self):
        # cmp byte [r13+0x3c], 4 -> 5
        self._rejects(self._patch(0x54c00ef + 4, b'\x05'))

    def test_wrap_compare_rejected(self):
        # jg -> jge
        self._rejects(self._patch(0x54c029a, b'\x7d'))

    def test_key_width_rejected(self):
        # mov edx, 20 -> 21
        self._rejects(self._patch(0x54c028a + 1, b'\x15'))

    def test_per_key_call_rejected(self):
        # call 0x5582180 retargeted by one
        self._rejects(self._patch(0x54c0345 + 1, b'\x37'))



class ExactTypeControls(unittest.TestCase):
    def test_call_bind_render_exact(self):
        import struct
        from unittest import mock
        class Va(int):
            pass
        class Fdes(list):
            pass
        class ResultDict(dict):
            pass
        data = b'\x00' * 16
        raw = b'\xe8' + struct.pack('<i', 0x3000 - 0x2005)
        with mock.patch.object(packet, 'read_va', lambda data, va, size: raw):
            self.assertEqual(packet.call_target(data, 0x2000), 0x3000)
            for fn, args in ((packet.call_target, (bytearray(data), 0x2000)),
                             (packet.call_target, (data, True)),
                             (packet.call_target, (data, Va(0x2000))),
                             (packet.call_target, (data, 8192.0)),
                             (packet.bind, (bytearray(data), [])),
                             (packet.bind, (data, Fdes())),
                             (packet.bind, (data, ()))):
                with self.assertRaisesRegex(ValueError, 'exact'):
                    fn(*args)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaisesRegex(ValueError, 'exact'):
            packet.render(ResultDict(a=1))


class FdeRecordControls(unittest.TestCase):
    def _bind(self, fdes):
        from unittest import mock
        with mock.patch.object(packet, 'fixed', lambda *a: None), \
             mock.patch.object(packet, 'call_target', lambda d, va: packet.CALLS[va]), \
             mock.patch.object(packet, 'rip_target', lambda d, va, p, l: {v[0]: v[3] for v in packet.REFERENCES}[va]), \
             mock.patch.object(packet, 'relative_relocations', lambda d: {packet.PREDICATE_SLOT: packet.PREDICATE, packet.DEFAULT_SLOT: packet.DEFAULT_CELL}), \
             mock.patch.object(packet, 'direct_calls', lambda d, t: []):
            return packet.bind(b'xx', fdes)

    def test_fde_records_exact(self):
        good = {'start': packet.BEGIN_BLOCK_A, 'end': packet.BEGIN_BLOCK_A + 0x10000}
        self.assertEqual(self._bind([good])['function'], '0x54b66b0')
        # An fde past the loop address never has its end read.
        self.assertEqual(self._bind([good, {'start': 0x6000000}])['function'], '0x54b66b0')
        for fdes in ([{'start': 0}], [{'end': 1}],
                     [{'start': float(packet.BEGIN_BLOCK_A), 'end': packet.BEGIN_BLOCK_A + 0x10000}]):
            with self.assertRaises(ValueError):
                self._bind(fdes)
        # A str-subclass key hash-equal to 'start'/'end' in an
        # fde record supplied that field to bind() through dict
        # lookup. Exact stored keys behave the same.
        class Resp(str):
            pass

        def respell(record, field):
            record = dict(record)
            record[Resp(field)] = record.pop(field)
            return record

        with self.assertRaises(ValueError):
            self._bind([respell(good, 'start')])
        with self.assertRaises(ValueError):
            self._bind([respell(good, 'end')])
        with self.assertRaises(ValueError):
            packet.render({'a': b'x'})
        with self.assertRaises(ValueError):
            packet.render({1: 'a'})


class BeginBlockCursorRenderCycleTest(unittest.TestCase):
    def test_render_refuses_cyclic_evidence(self):
        # Exact shapes were checked recursively with no cycle
        # tracking, so a cyclic exact dict/list died with
        # RecursionError, not ValueError.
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


if __name__ == '__main__':
    unittest.main()
