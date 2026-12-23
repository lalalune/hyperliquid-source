"""Node #115 bucket_guard constants: getter writes, constructor store, record readers. Mutations stay in a copied image."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import check, manifest_item
from fde_extents import fde_extents
import bucket_guard_constants_115 as packet

EVIDENCE = packet.PACKET / 'evidence.json'


class BucketGuardConstantsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(packet.ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_result(self):
        r = self.result
        self.assertEqual(r['sha256'], packet.SHA256)
        self.assertEqual(r['record_calls']['total'], 50)
        self.assertEqual(r['record_calls']['by_getter'],
                         {'0x26d4660': 11, '0x3704070': 8, '0x4770930': 1, '0x51eaff0': 30})
        self.assertEqual(r['record_calls']['count_argument'], [1])
        self.assertEqual(r['record']['rbx_operand_modrm_bytes'], {'0x8': [], '0x218': [], '0x238': ['0x15486f0']})
        for g in r['getters']:
            self.assertEqual(g['writes'], {'+0x0': 1, '+0x8': 'b', '+0x238': 10})
        self.assertFalse(r['gates_changed'])

    def test_committed_packet_matches(self):
        self.assertEqual(packet.render(self.result), EVIDENCE.read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(packet.main(['--out', tmp, '--check']), 0)

    def _patch(self, va, new):
        broken = bytearray(self.data)
        off, old = packet.read_va(self.data, va, len(new))
        self.assertEqual(len(old), len(new))
        self.assertNotEqual(old, new)
        broken[off:off + len(new)] = new
        return bytes(broken)

    def _rejects(self, data):
        with self.assertRaises(ValueError):
            packet.bind(data, self.fdes)

    def test_constructor_store_offset_rejected(self):
        # movsd [r14+0x218], xmm0 -> [r14+0x210]
        self._rejects(self._patch(0x1548dd2 + 5, b'\x10'))

    def test_getter_limit_rejected(self):
        # 0x51eaff0 stores 10 at +0x238 -> 11
        self._rejects(self._patch(0x51eb0e2 + 8, b'\x0b'))

    def test_getter_tag_rejected(self):
        # 0x4770930 writes 1 at +0x0 -> 0
        self._rejects(self._patch(0x47709e1 + 5, b'\x00'))

    def test_count_gate_rejected(self):
        # cmp r12, 10 -> cmp r12, 11
        self._rejects(self._patch(0x1547f4b + 3, b'\x0b'))

    def test_record_reads_a_rejected(self):
        # unpinned cmp [rbx+0x240], edi -> cmp [rbx+0x218], edi: only the operand scan sees it
        self._rejects(self._patch(0x1547562 + 2, b'\x18'))

    def test_rollover_result_read_rejected(self):
        # movapd xmm0, [rsp+0x220] -> [rsp+0xd8] between the call and the overwrite
        self._rejects(self._patch(0x1548727 + 5, b'\xd8\x00'))

    def test_count_argument_rejected(self):
        # first 0x51eaff0 record call passes esi = 2
        self._rejects(self._patch(0x5483deb + 1, b'\x02'))

    def test_seconds_constant_rejected(self):
        broken = bytearray(self.data)
        off, _ = packet.read_va(self.data, packet.SECONDS, 8)
        broken[off:off + 8] = struct.pack('<d', 601.0)
        self._rejects(bytes(broken))

    def test_slot_relocation_rejected(self):
        broken = bytearray(self.data)
        for sec in packet.sections(self.data):
            if sec['type'] != 4:
                continue
            for i in range(0, sec['size'], 24):
                va, info, addend = struct.unpack_from('<QQq', self.data, sec['offset'] + i)
                if va == 0x64e1018 and info & 0xffffffff == 8:
                    struct.pack_into('<q', broken, sec['offset'] + i + 16, addend + 16)
        self._rejects(bytes(broken))

    def test_getter_call_removed_rejected(self):
        # the only 0x4770930 call becomes a 5-byte nop
        (site,) = packet.direct_calls(self.data, {0x4770930})[0x4770930]
        self._rejects(self._patch(site, b'\x0f\x1f\x44\x00\x00'))

    def test_wrong_digest_rejected(self):
        broken = bytearray(self.data)
        broken[-1] ^= 1
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'hl-node'
            path.write_bytes(bytes(broken))
            with self.assertRaises(Exception):
                packet.generate(binary=path, output=Path(tmp) / 'out')



class ExactTypeControls(unittest.TestCase):
    def test_read_pin_frame_calls_operands_bind_render_exact(self):
        import struct
        from unittest import mock
        class Va(int):
            pass
        class Pin(tuple):
            pass
        class Fdes(list):
            pass
        class ResultDict(dict):
            pass
        data = b'\xe8' + struct.pack('<i', 0x200 - 5) + b'\x90' * 27
        secs = [{'name': '.text', 'type': 1, 'address': 0, 'offset': 0, 'size': len(data)}]
        with mock.patch.object(packet, 'sections', lambda data: secs):
            self.assertEqual(packet.read_va(data, 0, 1), (0, b'\xe8'))
            self.assertEqual(packet.pinned(data, (0, 'e8')), b'\xe8')
            self.assertEqual(packet.direct_calls(data, {0x200}), {0x200: [0]})
            self.assertEqual(packet.relocations(data), {})
            self.assertEqual(packet.frame([{'start': 0, 'end': 16}], 5), (0, 16))
            self.assertEqual(packet.le32(0x238), '38020000')
            for fn, args in ((packet.read_va, (bytearray(data), 0, 1)),
                             (packet.read_va, (data, True, 1)),
                             (packet.read_va, (data, 0, Va(1))),
                             (packet.pinned, (data, Pin((0, 'e8')))),
                             (packet.rip, (data, (0, 'e8'), Va(0))),
                             (packet.rip, (bytearray(data), (0, 'e8'))),
                             (packet.relocations, (bytearray(data),)),
                             (packet.frame, (Fdes([{'start': 0, 'end': 16}]), 5)),
                             (packet.frame, ([{'start': 0, 'end': 16}], 5.0)),
                             (packet.direct_calls, (bytearray(data), {0x200})),
                             (packet.base_operands, (bytearray(data), 3, {8})),
                             (packet.base_operands, (data, Va(3), {8})),
                             (packet.le32, (True,)),
                             (packet.le32, (568.0,)),
                             (packet.bind_getter, (bytearray(data), [], ())),
                             (packet.bind_getter, (data, Fdes(), ())),
                             (packet.bind_getter, (data, [], [])),
                             (packet.bind, (bytearray(data), [])),
                             (packet.bind, (data, Fdes()))):
                with self.assertRaisesRegex(ValueError, 'exact'):
                    fn(*args)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaisesRegex(ValueError, 'exact'):
            packet.render(ResultDict(a=1))


class FrameDirectBaseExactTypeControls(unittest.TestCase):
    def test_frame_entries_exact(self):
        class EntryDict(dict):
            pass
        self.assertEqual(packet.frame([{'start': 0, 'end': 16}], 5), (0, 16))
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        for fdes in ([EntryDict(start=0, end=16)],
                     [{'start': True, 'end': 16}],
                     [{'start': 0, 'end': True}]):
            with self.assertRaisesRegex(ValueError, 'exact'):
                packet.frame(fdes, 5)
    def test_direct_and_base_exact(self):
        class TargetSet(set):
            pass
        for targets in (TargetSet({0x200}), {True}, [0x200]):
            with self.assertRaisesRegex(ValueError, 'exact'):
                packet.direct_calls(bytes(64), targets)
        for disp in (TargetSet({8}), {True}, [8]):
            with self.assertRaisesRegex(ValueError, 'exact'):
                packet.base_operands(bytes(64), 3, disp)


class BucketGuardConstantsRenderExactTest(unittest.TestCase):
    def test_render_requires_exact_nested_evidence(self):
        # Only the top-level dict was exact-checked: fabricated
        # nested values rendered as if they were bind evidence.
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        shared = {'x': 1}
        self.assertEqual(
            packet.render({'a': shared, 'b': shared}),
            b'{\n  "a": {\n    "x": 1\n  },\n  "b": {\n    "x": 1\n  }\n}\n')
        # Committed evidence holds finite doubles.
        self.assertEqual(packet.render({'a': 1.5}), b'{\n  "a": 1.5\n}\n')
        for bad in ({'a': float('inf')}, {'a': (1,)}, {1: 'a'},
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
