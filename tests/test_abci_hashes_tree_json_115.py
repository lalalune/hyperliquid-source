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



class ExactRecordTests(unittest.TestCase):
    """Malformed evidence records are refused cleanly, never credited or leaked."""

    def setUp(self):
        self._saved = {n: getattr(packet, n) for n in
                       ('fixed', 'rip_target', 'read_va', 'direct_calls')}
        packet.fixed = lambda data, va, expect: None
        packet.rip_target = lambda data, va, prefix, length: {
            r[0]: r[3] for r in packet.REFERENCES}[va]
        packet.read_va = lambda data, va, n: {
            packet.EMPTY_HEX: b'0x', packet.DIGITS: b'000102'}[va]
        packet.direct_calls = lambda data, t: {
            packet.NODE: [0x5025add, 0x5025c81], packet.LEAF: [1, 2, 3]}[t]
        self.fdes = [{'start': packet.NODE, 'end': 0x5025d00}]

    def tearDown(self):
        for n, v in self._saved.items():
            setattr(packet, n, v)

    def test_genuine_bind_and_tree(self):
        result = packet.bind(b'x' * 100, self.fdes)
        self.assertEqual(result['derived_example']['length'], 147)
        self.assertEqual(packet.render_tree([(2 ** 64 - 1, bytes(32))]),
                         '[[18446744073709551615,"0x' + '00' * 32 + '"]]')

    def test_bind_refuses_inexact_data_and_fdes(self):
        for data, fdes in (('x', self.fdes), (bytearray(b'x'), self.fdes),
                           (b'x', 'abc'), (b'x', None),
                           (b'x', [{'start': float(packet.NODE), 'end': 0x5025d00}]),
                           (b'x', [{'start': packet.NODE}]),
                           (b'x', [{'start': 1, 'end': 2}]),
                           (b'x', ['abc'])):
            with self.assertRaises(ValueError):
                packet.bind(data, fdes)

    def test_bind_refuses_inexact_delegated_records(self):
        packet.rip_target = lambda d, va, p, l: float(
            {r[0]: r[3] for r in packet.REFERENCES}[va])
        with self.assertRaises(ValueError):
            packet.bind(b'x', self.fdes)
        packet.rip_target = self._saved['rip_target']
        packet.read_va = lambda d, va, n: bytearray(
            {packet.EMPTY_HEX: b'0x', packet.DIGITS: b'000102'}[va])
        with self.assertRaises(ValueError):
            packet.bind(b'x', self.fdes)
        packet.read_va = self._saved['read_va']
        for calls in ([float(x) for x in (0x5025add, 0x5025c81)], 'abc',
                      (0x5025add, 0x5025c81)):
            packet.direct_calls = lambda d, t, c=calls: c if t == packet.NODE else [1]
            with self.assertRaises(ValueError):
                packet.bind(b'x', self.fdes)

    def test_render_tree_refuses_inexact_children(self):
        leaf = bytes(range(32))
        for children in ([(1.0, leaf)], [(True, leaf)], [(-1, leaf)],
                         [(2 ** 64, leaf)], [('1', leaf)], [(0, bytearray(leaf))],
                         [(0, b'\x00')], [(0, b'')], [(0, 'ab')], [(0, ((1, leaf),))],
                         ((0, leaf),), 'abc', [(0,)], [(0, [(1.5, leaf)])]):
            with self.assertRaises(ValueError):
                packet.render_tree(children)

    def test_render_refuses_inexact_json(self):
        for result in ({'a': float('nan')}, {'a': float('inf')}, {'a': -0.0},
                       {(1, 2): 3}, {1: 'x'}, {'a': b'x'}):
            with self.assertRaises(ValueError):
                packet.render(result)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')

    def test_render_refuses_cyclic_and_deep_records(self):
        cyclic_tree = []
        cyclic_tree.append((0, cyclic_tree))
        with self.assertRaises(ValueError):
            packet.render_tree(cyclic_tree)
        deep_tree = [(0, bytes(32))]
        for _ in range(200):
            deep_tree = [(0, deep_tree)]
        with self.assertRaises(ValueError):
            packet.render_tree(deep_tree)
        cyclic_json = {}
        cyclic_json['self'] = cyclic_json
        with self.assertRaises(ValueError):
            packet.render(cyclic_json)
        deep_json = {'a': 1}
        for _ in range(200):
            deep_json = {'a': deep_json}
        with self.assertRaises(ValueError):
            packet.render(deep_json)
        shallow = {'a': {'b': [1, 2]}}
        self.assertEqual(packet.render(shallow),
                         b'{\n  "a": {\n    "b": [\n      1,\n      2\n    ]\n  }\n}\n')
        self.assertEqual(packet.render_tree([(1, [(2, bytes(32))])]),
                         '[[1,[[2,"0x' + '00' * 32 + '"]]]]')

    def test_generate_refuses_non_path(self):
        with self.assertRaises(ValueError):
            packet.generate(binary='/tmp/nope', output=Path('/tmp/out-x'))
        with self.assertRaises(ValueError):
            packet.generate(binary=Path('/tmp/nope'), output='/tmp/out-x')


if __name__ == '__main__':
    unittest.main()
