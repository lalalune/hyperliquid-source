"""Node #115 abci_hashes exchange_abci_hash JSON shape. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import abci_hashes_tree_json_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-abci-hashes-tree-json-115/evidence.json'


class AbciHashesTreeJsonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_shape(self):
        self.assertEqual(self.result['node_writer']['direct_calls_in_fn'], ['0x5025add', '0x5025c81'])
        example = self.result['derived_example']
        self.assertEqual(example['length'], 147)
        self.assertTrue(example['json'].startswith('[[0,"0x000102'))
        self.assertIn('],[3,"0x2021', example['json'])
        self.assertNotIn(' ', example['json'])
        self.assertEqual(packet.render_tree([]), '[]')
        self.assertFalse(self.result['gates_changed'])

    def test_committed_packet_matches(self):
        self.assertEqual(packet.render(self.result), PACKET.read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(packet.main(['--out', tmp, '--check']), 0)

    def _patch(self, va, new):
        broken = bytearray(self.data)
        sec = next(s for s in sections(self.data)
                   if s['type'] != 8 and s['address'] <= va < s['address'] + s['size'])
        off = sec['offset'] + va - sec['address']
        broken[off:off + len(new)] = new
        return bytes(broken)

    def _rejects(self, data):
        with self.assertRaises(ValueError):
            packet.bind(data, self.fdes)

    def test_element_open_rejected(self):
        # '[' -> '{' for the first element
        self._rejects(self._patch(0x5025a5f + 3, b'\x7b'))

    def test_separator_rejected(self):
        # ',' between index and child -> ':'
        self._rejects(self._patch(0x5025abf + 4, b'\x3a'))

    def test_field_colon_rejected(self):
        # ':' after the key -> '='
        self._rejects(self._patch(0x506d581 + 3, b'\x3d'))

    def test_stride_rejected(self):
        # add r14, 0x30 -> 0x28
        self._rejects(self._patch(0x5025cf6 + 3, b'\x28'))

    def test_leaf_offset_rejected(self):
        # lea rdx, [elem+9] -> [elem+8]
        self._rejects(self._patch(0x5025b28 + 3, b'\x08'))

    def test_trim_rejected(self):
        # xor r8d, r8d -> xor r8d, r9d (trim byte no longer 0)
        self._rejects(self._patch(0x4e1c25d + 2, b'\xc8'))

    def test_empty_literal_rejected(self):
        # "0x" literal -> "0X"
        self._rejects(self._patch(packet.EMPTY_HEX + 1, b'X'))

    def test_recursion_rejected(self):
        # retarget the first recursive call
        self._rejects(self._patch(0x5025add + 1, b'\x2f'))



class ExactTypeControls(unittest.TestCase):
    def test_render_tree_and_bind_require_exact_types(self):
        from unittest import mock
        self.assertTrue(packet.render_tree(packet.EXAMPLE).startswith('[[0,"0x000102'))
        self.assertEqual(packet.render_tree([(1, [(2, b'\xab')])]), '[[1,[[2,"0xab"]]]]')
        self.assertEqual(packet.render_tree([]), '[]')
        for bad in (((0, b'\x00'),), [[0, b'\x00']], [(True, b'\x00')],
                    [(1.0, b'\x00')], [(0, bytearray(b'\x00'))],
                    [(0, ((1, b'\x00'),))]):
            with self.assertRaises(ValueError):
                packet.render_tree(bad)
        refs = {va: target for va, prefix, length, target in packet.REFERENCES}
        calls = {packet.NODE: [0x5025add, 0x5025c81], packet.LEAF: []}
        fdes = [{'start': packet.NODE, 'end': packet.NODE + 0x1000}]
        with mock.patch.object(packet, 'fixed', lambda *a: None), \
                mock.patch.object(packet, 'rip_target', lambda data, va, prefix, length: refs[va]), \
                mock.patch.object(packet, 'read_va',
                                  lambda data, va, n: b'0x' if n == 2 else b'000102'), \
                mock.patch.object(packet, 'direct_calls', lambda data, target: calls[target]):
            result = packet.bind(b'xx', fdes)
            self.assertEqual(result['derived_example']['json'], packet.render_tree(packet.EXAMPLE))
            with self.assertRaises(ValueError):
                packet.bind(bytearray(b'xx'), fdes)


from unittest import mock


class TruncatedInputRegressionTests(unittest.TestCase):
    def test_render_tree_refuses_out_of_domain_indexes(self):
        self.assertEqual(packet.render_tree([(1, [(2, b'\xab')])]), '[[1,[[2,"0xab"]]]]')
        self.assertEqual(packet.render_tree([((1 << 64) - 1, b'\xab')]), '[[18446744073709551615,"0xab"]]')
        for bad in ([(-1, b'\xab')], [(1 << 64, b'\xab')]):
            with self.assertRaises(ValueError):
                packet.render_tree(bad)

    def test_render_tree_refuses_cyclic_and_deep_trees(self):
        cyc = []
        cyc.append((0, cyc))
        with self.assertRaises(ValueError):
            packet.render_tree(cyc)
        deep = b'\xab'
        for _ in range(200):
            deep = [(0, deep)]
        with self.assertRaises(ValueError):
            packet.render_tree(deep)

    def _bind(self, fdes):
        refs = {va: t for va, p, l, t in packet.REFERENCES}
        calls = {packet.NODE: [0x5025ADD, 0x5025C81], packet.LEAF: []}
        with mock.patch.object(packet, 'fixed', lambda *a: None), \
                mock.patch.object(packet, 'rip_target', lambda d, va, p, l: refs[va]), \
                mock.patch.object(packet, 'read_va', lambda d, va, n: b'0x' if n == 2 else b'000102'), \
                mock.patch.object(packet, 'direct_calls', lambda d, t: calls[t]):
            return packet.bind(b'xx', fdes)

    def test_bind_validates_reached_node_fde(self):
        good = [{'start': packet.NODE, 'end': packet.NODE + 0x1000}]
        self.assertEqual(self._bind(good)['task'], 'RE-008')
        self.assertEqual(self._bind(good + [{'end': 1}])['task'], 'RE-008')
        for bad in ([{'start': 0x1000, 'end': 0x2000}], [{'end': 1}] + good,
                    [{'start': float(packet.NODE), 'end': packet.NODE + 0x1000}], None):
            with self.assertRaises(ValueError):
                self._bind(bad)

    def test_render_rejects_fabricated_values(self):
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        for bad in ({'a': b'x'}, {1: 'a'}, {'a': 1.5}, {'a': [{'b': b'x'}]}):
            with self.assertRaises(ValueError):
                packet.render(bad)

    def test_render_refuses_non_dict(self):
        with self.assertRaises(ValueError):
            packet.render([1])

    def test_render_refuses_cyclic_and_deep_values(self):
        cyc = []
        cyc.append(cyc)
        with self.assertRaises(ValueError):
            packet.render({'a': cyc})
        cycd = {}
        cycd['a'] = cycd
        with self.assertRaises(ValueError):
            packet.render(cycd)
        deep = 1
        for _ in range(200):
            deep = [deep]
        with self.assertRaises(ValueError):
            packet.render({'a': deep})
        class LyingMeta(type):
            def __eq__(cls, other):
                return True
            __hash__ = type.__hash__
        class Lying(metaclass=LyingMeta):
            pass
        with self.assertRaises(ValueError):
            packet.render({'a': Lying()})
        shared = [1, 2]
        self.assertEqual(packet.render({'a': shared, 'b': shared}),
                         b'{\n  "a": [\n    1,\n    2\n  ],\n'
                         b'  "b": [\n    1,\n    2\n  ]\n}\n')

class FdeExactFieldKeysTest(unittest.TestCase):
    def test_respelled_fde_fields_refused(self):
        class Resp(str):
            pass

        refs = {va: t for va, p, l, t in packet.REFERENCES}
        calls = {packet.NODE: [0x5025ADD, 0x5025C81], packet.LEAF: []}

        def bind(fdes):
            with mock.patch.object(packet, 'fixed', lambda *a: None), \
                    mock.patch.object(packet, 'rip_target',
                                      lambda d, va, p, l: refs[va]), \
                    mock.patch.object(packet, 'read_va',
                                      lambda d, va, n: b'0x' if n == 2 else b'000102'), \
                    mock.patch.object(packet, 'direct_calls',
                                      lambda d, t: calls[t]):
                return packet.bind(b'xx', fdes)

        good = [{'start': packet.NODE, 'end': packet.NODE + 0x1000}]
        self.assertEqual(bind(good)['task'], 'RE-008')
        # end stays unread on a non-NODE record, records after the
        # NODE record stay unread, and unrelated extra keys stay unread.
        self.assertEqual(
            bind([{'start': 0x1000, Resp('end'): 0x2000}] + good)['task'],
            'RE-008')
        self.assertEqual(bind(good + [{Resp('start'): 1}])['task'], 'RE-008')
        extra = [dict(good[0])]
        extra[0][Resp('bogus')] = 1
        self.assertEqual(bind(extra)['task'], 'RE-008')
        for field in ('start', 'end'):
            respelled = [{Resp(k) if k == field else k: v
                          for k, v in good[0].items()}]
            with self.subTest(field=field), self.assertRaises(ValueError):
                bind(respelled)


if __name__ == '__main__':
    unittest.main()
