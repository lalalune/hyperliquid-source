"""Node #115 abci hash tree encoding. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import abci_hash_tree_encoding_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-abci-hash-tree-encoding-115/evidence.json'


class AbciHashTreeEncodingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_censuses(self):
        self.assertEqual(self.result['node']['direct_calls'], ['0x41c51a5', '0x41c7893'])
        self.assertEqual(self.result['element']['direct_calls'], ['0x4144559', '0x4144689'])
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

    def test_derived_encoding(self):
        self.assertEqual(packet.enc_array_len(2), b'\x92')
        self.assertEqual(packet.enc_array_len(16), b'\xdc\x00\x10')
        self.assertEqual(packet.enc_uint(58), b'\x3a')
        self.assertEqual(packet.enc_uint(0x80), b'\xcc\x80')
        leaf = packet.enc_leaf(bytes(32))
        self.assertEqual(leaf[:4], b'\xd9\x42' + b'0x')
        self.assertEqual(len(leaf), 68)
        ex = self.result['derived_example']
        self.assertEqual((ex['length'], ex['prefix_hex'], ex['second_element_head_hex']),
                         (141, '929200d94230', '9203d94230'))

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

    def test_config_dword_rejected(self):
        # 0x400 -> 0x500
        self._rejects(self._patch(0x41c5185 + 5, b'\x05'))

    def test_pair_header_rejected(self):
        # mov edx, 2 -> 3 (three-element element array)
        self._rejects(self._patch(0x41c7800 + 1, b'\x03'))

    def test_fixarray_marker_rejected(self):
        # or sil, 0x90 -> 0x80 (map marker)
        self._rejects(self._patch(0x3d52357 + 3, b'\x80'))

    def test_uint8_marker_rejected(self):
        # 0xcc -> 0xd0 (int8)
        self._rejects(self._patch(0x3d51925 + 3, b'\xd0'))

    def test_str8_marker_rejected(self):
        # 0xd9 -> 0xc4 (bin8)
        self._rejects(self._patch(0x41c6160 + 3, b'\xc4'))

    def test_hex_prefix_rejected(self):
        # "0x" -> "0X"
        self._rejects(self._patch(0x2eabb62 + 4, b'\x58'))

    def test_hex_table_rejected(self):
        # lowercase table -> uppercase 'A'
        self._rejects(self._patch(packet.HEX_TABLE + 10, b'A'))

    def test_element_stride_rejected(self):
        # add r15, 0x30 -> 0x28
        self._rejects(self._patch(0x414469c + 3, b'\x28'))


class EncExactTypeTest(unittest.TestCase):
    def test_encoders_require_exact_int_in_range(self):
        class Invented(int):
            def __ror__(self, other):
                return 0x9f

        for fn, bad in ((packet.enc_array_len, (True, Invented(2), 2.0, -1, 1 << 32)),
                        (packet.enc_uint, (True, Invented(58), 58.0, -1, 1 << 64))):
            for value in bad:
                with self.subTest(fn=fn.__name__, value=repr(value)):
                    with self.assertRaises(ValueError):
                        fn(value)
        self.assertEqual(packet.enc_array_len(2), b'\x92')
        self.assertEqual(packet.enc_array_len((1 << 32) - 1), b'\xdd\xff\xff\xff\xff')
        self.assertEqual(packet.enc_uint(58), b'\x3a')
        self.assertEqual(packet.enc_uint((1 << 64) - 1),
                         b'\xcf\xff\xff\xff\xff\xff\xff\xff\xff')



from unittest import mock


class TruncatedInputRegressionTests(unittest.TestCase):
    def test_enc_leaf_requires_exact_32_byte_digest(self):
        self.assertEqual(packet.enc_leaf(bytes(32))[:4], b'\xd9B0x')
        for bad in (b'\x00' * 31, b'', 'ab' * 32, None, [0] * 32):
            with self.assertRaises(ValueError):
                packet.enc_leaf(bad)

    def test_enc_tree_refuses_malformed_cyclic_and_deep_trees(self):
        self.assertEqual(packet.enc_tree([(0, bytes(32))])[:3], b'\x91\x92\x00')
        for bad in (5, 'ab', {0: bytes(32)}, bytearray(32)):
            with self.assertRaises(ValueError):
                packet.enc_tree(bad)
        cyc = []
        cyc.append((0, cyc))
        with self.assertRaises(ValueError):
            packet.enc_tree(cyc)
        deep = bytes(32)
        for _ in range(200):
            deep = [(0, deep)]
        with self.assertRaises(ValueError):
            packet.enc_tree(deep)

    def test_call_target_refuses_short_reads_and_float_va(self):
        with mock.patch.object(packet, 'read_va', lambda d, va, n: b'\xe8\xf6\xff\xff\xff'):
            self.assertEqual(packet.call_target(b'xx', 0x1000), 0x1000 + 5 - 10)
            with self.assertRaises(ValueError):
                packet.call_target(b'xx', float(0x1000))
        for raw in (b'\xe8\xf6', b''):
            with mock.patch.object(packet, 'read_va', lambda d, va, n, r=raw: r):
                with self.assertRaises(ValueError):
                    packet.call_target(b'xx', 0x1000)

    def test_render_rejects_fabricated_values(self):
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        for bad in ({'a': b'x'}, {1: 'a'}, {'a': 1.5}, {'a': [{'b': b'x'}]}):
            with self.assertRaises(ValueError):
                packet.render(bad)

    def test_render_refuses_non_dict(self):
        with self.assertRaises(ValueError):
            packet.render([1])


class AbciHashTreeEncodingRenderCycleTest(unittest.TestCase):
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



class AbciHashTreeEncodingSurrogateRenderTest(unittest.TestCase):
    def test_render_refuses_surrogate_text(self):
        # Exact str keys/values were accepted without a UTF-8
        # check, so a lone surrogate rendered as the invalid
        # JSON escape for U+D800 instead of refusing.
        self.assertEqual(packet.render({'a': 'x'}),
                         b'{\n  "a": "x"\n}\n')
        for bad in ({'a': '\ud800'}, {'\ud800': 1}, {'a': [['\udfff']]}):
            with self.assertRaises(ValueError):
                packet.render(bad)


if __name__ == '__main__':
    unittest.main()
