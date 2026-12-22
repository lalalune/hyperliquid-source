"""Node #115 per-user state value fields and types. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
import user_state_value_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-user-state-value-115/evidence.json'


class UserStateValueTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        cls.result = packet.bind(cls.data)

    def test_read_va_exact(self):
        for make in (lambda: packet.read_va(self.data, True, 1),
                     lambda: packet.read_va(self.data, 0x1000, 1.0),
                     lambda: packet.read_va("image", 0x1000, 1),
                     lambda: packet.rip_target(
                         self.data, 0x1000, "\xe8", 5),
                     lambda: packet.read_va(
                         self.data, (1 << 64) + 0x1000, 1),
                     lambda: packet.read_va(self.data, 0x1000, 1 << 64),
                     lambda: packet.read_va(self.data, -1, 1),
                     lambda: packet.rip_target(
                         self.data, 0x1000, b"\xe8\x00", 1)):
            with self.assertRaises(ValueError):
                make()

    def test_buffer_subclass_spellings_refused(self):
        # A bytes/bytearray subclass whose __getitem__ forges slices
        # must not spell the binary image or an instruction prefix:
        # read_va/bind would check forged bytes, not the image.
        class EvilBytes(bytes):
            def __getitem__(self, key):
                if isinstance(key, slice):
                    return b"\xde\xad\xbe\xef"[:key.stop - key.start]
                return super().__getitem__(key)

        class EvilBytearray(bytearray):
            def __getitem__(self, key):
                if isinstance(key, slice):
                    return bytearray(
                        b"\xde\xad\xbe\xef")[:key.stop - key.start]
                return super().__getitem__(key)

        for make in (lambda: packet.read_va(
                         EvilBytes(bytes(16)), 0x1000, 4),
                     lambda: packet.read_va(
                         EvilBytearray(bytes(16)), 0x1000, 4),
                     lambda: packet.bind(EvilBytes(bytes(16))),
                     lambda: packet.rip_target(
                         self.data, 0x1000, EvilBytes(b"\xe8"), 5)):
            with self.assertRaises(ValueError):
                make()
        # Exact buffers still read as before.
        expect = packet.read_va(self.data, 0x3beac14, 4)
        self.assertEqual(
            bytes(packet.read_va(bytearray(self.data), 0x3beac14, 4)),
            expect)
        self.assertEqual(
            bytes(packet.read_va(memoryview(self.data), 0x3beac14, 4)),
            expect)

    def test_multidimensional_memoryview_image_refused(self):
        # cast("B") flattens a C-contiguous multi-dimensional (or
        # 0-d) view, so it must refuse instead of reading an image
        # spelling nobody supplied flat.
        flat = bytes(range(64))
        for view in (memoryview(flat).cast('B', shape=[8, 8]),
                     memoryview(flat).cast('B', shape=[64, 1]),
                     memoryview(b'a').cast('B', shape=[])):
            with self.assertRaisesRegex(ValueError, 'bytes-like'):
                packet._bytes_like(view, 'image')
        # Contiguous 1-D spellings still read as before, wide
        # formats in underlying bytes.
        self.assertEqual(
            bytes(packet._bytes_like(memoryview(flat), 'image')), flat)
        self.assertEqual(
            bytes(packet._bytes_like(
                memoryview(b'abcd').cast('H'), 'image')), b'abcd')

    def test_fields(self):
        f = self.result['fields']
        self.assertEqual(list(f), ['u', 'p', 'D', 'l', 'S', 'r'])
        self.assertEqual(f['u']['type'], 'i64')
        self.assertEqual(f['r']['type'], 'u64')
        self.assertEqual(self.result['p_struct']['n']['offset'], '+0x20')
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
            packet.bind(data)

    def test_signed_writer_rejected(self):
        # neg rcx -> not rcx
        self._rejects(self._patch(0x41d5392, b'\xd1'))

    def test_unsigned_formatter_rejected(self):
        # mov eax,0x14 -> mov eax,0x15
        self._rejects(self._patch(0x46ef582, b'\x15'))

    def test_field_name_rejected(self):
        # 'D' -> 'E'
        self._rejects(self._patch(0x7bad69, b'E'))

    def test_u_offset_rejected(self):
        # [rdi+0x48] -> [rdi+0x50]
        self._rejects(self._patch(0x3beac17, b'\x50'))

    def test_p_item_stride_rejected(self):
        # rcx*9 -> rcx*5
        self._rejects(self._patch(0x4664a56, b'\x89'))

    def test_d_item_stride_rejected(self):
        # rcx*3 -> rcx*5
        self._rejects(self._patch(0x464d146, b'\x89'))

    def test_l_display_rejected(self):
        # 'T' -> 'U'
        self._rejects(self._patch(0x46dd745, b'\x55'))

    def test_s_writer_call_rejected(self):
        # retarget the S call by one byte
        self._rejects(self._patch(0x3beafea, b'\x00'))



class ExactUserStateValueControls(unittest.TestCase):
    def test_exact_buffer_rip_and_render_operands(self):
        with self.assertRaisesRegex(ValueError, 'bytes-like'):
            packet._bytes_like(memoryview(b'abcd')[::2], 'image')
        with self.assertRaisesRegex(ValueError, 'positive'):
            packet.read_va(b'', 0x1000, 0)
        for length in (1, 2, 3, 4):
            with self.assertRaisesRegex(ValueError, 'rel32'):
                packet.rip_target(b'', 0x1000, b'\xe8', length)
        for bad in ({'a': (1,)}, {1: 'a'}, {'a': float('nan')}, [('a', 1)]):
            with self.assertRaisesRegex(ValueError, 'render requires'):
                packet.render(bad)


class UserStateValueRenderCycleTest(unittest.TestCase):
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


if __name__ == '__main__':
    unittest.main()
