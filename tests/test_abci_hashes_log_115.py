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


class ExactRecordTests(unittest.TestCase):
    """Malformed evidence records are refused cleanly, never credited or leaked."""

    def setUp(self):
        self._saved = {n: getattr(packet, n) for n in
                       ('fixed', 'rip_target', 'relative_relocations', 'read_va',
                        'direct_calls', 'frame')}
        packet.fixed = lambda data, va, expect: None
        packet.rip_target = lambda data, va, prefix, length: {
            r[0]: r[3] for r in packet.REFERENCES}[va]
        packet.relative_relocations = lambda data: dict(packet.RELOCATIONS)
        packet.read_va = lambda data, va, n: packet.STRINGS[va]
        packet.direct_calls = lambda data, t: {
            packet.LINE: [0x548d9e9, 0x548dbf9],
            packet.SERIALISE: [0x4e3a8dc],
            packet.RECORD: [0x50e600e],
            packet.TREE_FIELD: [0x537d67b]}[t]
        packet.frame = lambda fdes, v: {
            0x548d9e9: packet.STEP_B, 0x548dbf9: packet.STEP_A}[v]

    def tearDown(self):
        for name, fn in self._saved.items():
            setattr(packet, name, fn)

    def test_genuine_bind_unchanged(self):
        result = packet.bind(b'x' * 100, [])
        self.assertEqual(result['calls'],
                         {'0x548d9e9': '0x548d8c0', '0x548dbf9': '0x548dad0'})

    def test_bind_refuses_malformed_data_and_fdes(self):
        for bad in ('x' * 100, bytearray(b'x' * 100), None, 5):
            with self.assertRaises(ValueError):
                packet.bind(bad, [])
        for bad in ('abc', None, 5):
            with self.assertRaises(ValueError):
                packet.bind(b'x', bad)

    def test_bind_refuses_malformed_delegated_records(self):
        packet.relative_relocations = lambda data: {
            k: float(v) for k, v in packet.RELOCATIONS.items()}
        with self.assertRaises(ValueError):
            packet.bind(b'x', [])
        packet.relative_relocations = lambda data: []
        with self.assertRaises(ValueError):
            packet.bind(b'x', [])
        packet.relative_relocations = lambda data: dict(packet.RELOCATIONS)
        packet.rip_target = lambda data, va, p, l: float(
            {r[0]: r[3] for r in packet.REFERENCES}[va])
        with self.assertRaises(ValueError):
            packet.bind(b'x', [])
        packet.rip_target = self._saved['rip_target']
        packet.rip_target = lambda data, va, p, l: {
            r[0]: r[3] for r in packet.REFERENCES}[va]
        packet.read_va = lambda data, va, n: bytearray(packet.STRINGS[va])
        with self.assertRaises(ValueError):
            packet.bind(b'x', [])

    def test_bind_refuses_malformed_call_records(self):
        packet.direct_calls = lambda data, t: [float(x) for x in {
            packet.LINE: [0x548d9e9, 0x548dbf9],
            packet.SERIALISE: [0x4e3a8dc],
            packet.RECORD: [0x50e600e],
            packet.TREE_FIELD: [0x537d67b]}[t]]
        with self.assertRaises(ValueError):
            packet.bind(b'x', [])
        packet.direct_calls = lambda data, t: {
            packet.LINE: [0x548d9e9, 0x548dbf9],
            packet.SERIALISE: [0x4e3a8dc],
            packet.RECORD: [0x50e600e],
            packet.TREE_FIELD: [0x537d67b]}[t]
        packet.frame = lambda fdes, v: float(
            {0x548d9e9: packet.STEP_B, 0x548dbf9: packet.STEP_A}[v])
        with self.assertRaises(ValueError):
            packet.bind(b'x', [])

    def test_render_refuses_malformed_records(self):
        for bad in ({'a': float('nan')}, {'a': float('inf')}, {(1, 2): 3},
                    {1: 'x'}, {'a': b'x'}, 'abc', {'a': -0.0}):
            with self.assertRaises(ValueError):
                packet.render(bad)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')

    def test_bind_refuses_malformed_fde_entries(self):
        # frame() reads f['start'] <= va < f['end'] off every entry, so a
        # non-record entry (or float/bool bounds) must refuse here instead
        # of leaking KeyError/TypeError or crediting a bogus extent.
        good = [{'start': 0x548d8c0, 'end': 0x548dad0},
                {'start': 0x548dad0, 'end': 0x548db00}]
        self.assertEqual(packet.bind(b'x' * 100, good)['calls'],
                         {'0x548d9e9': '0x548d8c0', '0x548dbf9': '0x548dad0'})
        for bad in (['x'], [None], [5], [{'start': 1}], [{'end': 2}],
                    [{'start': 1.0, 'end': 2}], [{'start': True, 'end': 2}],
                    [{'start': 3, 'end': 2}]):
            with self.assertRaises(ValueError):
                packet.bind(b'x' * 100, bad)

    def test_render_refuses_deeply_nested_records(self):
        deep = {}
        node = deep
        for _ in range(200):
            node['a'] = {}
            node = node['a']
        with self.assertRaises(ValueError):
            packet.render(deep)
        shallow = {}
        node = shallow
        for _ in range(10):
            node['a'] = {}
            node = node['a']
        self.assertTrue(packet.render(shallow).endswith(b'}\n'))

    def test_generate_refuses_malformed_paths(self):
        for bad in ('/tmp/nope', 5, None):
            with self.assertRaises(ValueError):
                packet.generate(binary=bad, output=Path('/tmp/out-x'))


if __name__ == '__main__':
    unittest.main()
