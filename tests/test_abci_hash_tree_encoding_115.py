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


class ExactRecordTests(unittest.TestCase):
    """Malformed evidence records are refused cleanly, never credited or leaked."""

    def setUp(self):
        import freeze_snapshot_115
        self._freeze = freeze_snapshot_115
        self._saved = {n: getattr(packet, n) for n in
                       ('read_va', 'relative_relocations', 'direct_calls')}
        self._saved_freeze_read = freeze_snapshot_115.read_va
        calls = {site: target for site, target in packet.CALLS}
        slots = {site: slot for site, slot in packet.SLOT_CALLS}
        tables = {site: prefix for site, prefix in packet.TABLE_REFS}

        def genuine_bytes(data, va, n):
            if va in packet.FIXED:
                return bytes.fromhex(packet.FIXED[va])[:n].ljust(n, b'\x00')
            if va in calls:
                raw = b'\xe8' + (calls[va] - (va + 5)).to_bytes(4, 'little', signed=True)
                return raw[:n].ljust(n, b'\x00')
            if va in slots:
                raw = b'\xff\x15' + (slots[va] - (va + 6)).to_bytes(4, 'little', signed=True)
                return raw[:n].ljust(n, b'\x00')
            if va in tables:
                p = tables[va]
                raw = bytearray(7)
                raw[:len(p)] = p
                raw[len(p):len(p) + 4] = (packet.HEX_TABLE - (va + 7)).to_bytes(4, 'little', signed=True)
                return bytes(raw)[:n].ljust(n, b'\x00')
            if va == packet.HEX_TABLE:
                return b'0123456789abcdef'[:n].ljust(n, b'\x00')
            return b'\x00' * n

        self._genuine_bytes = genuine_bytes
        packet.read_va = genuine_bytes
        freeze_snapshot_115.read_va = genuine_bytes
        packet.relative_relocations = lambda d: {packet.HEX_SLOT: packet.HEX}
        census = {packet.NODE: [0x41c51a5, 0x41c7893],
                  packet.ELEMENT: [0x4144559, 0x4144689]}
        self._census = census
        packet.direct_calls = lambda d, t: list(census[t])
        fns = (packet.ROOT_FN, packet.NODE, packet.ELEMENT, packet.INDEX,
               packet.ARRAY_LEN, packet.MARKER, packet.UINT, packet.STR, packet.HEX)
        self.fdes = [{'start': s, 'end': s + 0x800} for s in fns]

    def tearDown(self):
        for n, v in self._saved.items():
            setattr(packet, n, v)
        self._freeze.read_va = self._saved_freeze_read

    def test_genuine_bind(self):
        result = packet.bind(b'x' * 64, [dict(f) for f in self.fdes])
        self.assertEqual(result['node']['direct_calls'], ['0x41c51a5', '0x41c7893'])
        self.assertEqual(result['element']['direct_calls'], ['0x4144559', '0x4144689'])
        self.assertEqual(result['derived_example']['length'], 141)
        self.assertFalse(result['gates_changed'])

    def test_bind_refuses_inexact_data_and_fdes(self):
        for data, fdes in (('x' * 64, self.fdes), (bytearray(b'x' * 64), self.fdes),
                           (b'x', tuple(self.fdes)), (b'x', None), (b'x', ['abc']),
                           (b'x', [{'start': packet.ROOT_FN}]),
                           (b'x', [{'start': float(packet.ROOT_FN),
                                    'end': packet.ROOT_FN + 0x800}]
                            + [dict(f) for f in self.fdes[1:]]),
                           (b'x', [{'start': packet.ROOT_FN,
                                    'end': float(packet.ROOT_FN + 0x800)}]
                            + [dict(f) for f in self.fdes[1:]]),
                           (b'x', [{'start': True, 'end': packet.ROOT_FN + 0x800}]
                            + [dict(f) for f in self.fdes[1:]]),
                           (b'x', [dict(f) for f in self.fdes] + [{'start': 10, 'end': 5}]),
                           (b'x', [dict(f) for f in self.fdes[:-1]]),
                           (b'x', [dict(f) for f in self.fdes]
                            + [{'start': packet.NODE, 'end': packet.NODE + 0x100}])):
            with self.assertRaises(ValueError):
                packet.bind(data, fdes)

    def test_bind_refuses_inexact_delegated_records(self):
        packet.relative_relocations = lambda d: {packet.HEX_SLOT: float(packet.HEX)}
        with self.assertRaises(ValueError):
            packet.bind(b'x', self.fdes)
        packet.relative_relocations = lambda d: [(packet.HEX_SLOT, packet.HEX)]
        with self.assertRaises(ValueError):
            packet.bind(b'x', self.fdes)
        packet.relative_relocations = lambda d: {float(packet.HEX_SLOT): packet.HEX}
        with self.assertRaises(ValueError):
            packet.bind(b'x', self.fdes)
        packet.relative_relocations = lambda d: {packet.HEX_SLOT: packet.HEX}
        packet.read_va = lambda d, va, n: bytearray(self._genuine_bytes(d, va, n))
        self._freeze.read_va = packet.read_va
        with self.assertRaises(ValueError):
            packet.bind(b'x', self.fdes)
        call_sites = {s for s, _ in packet.CALLS}
        packet.read_va = lambda d, va, n: (
            self._genuine_bytes(d, va, n)[:3] if va in call_sites
            else self._genuine_bytes(d, va, n))
        self._freeze.read_va = packet.read_va
        with self.assertRaises(ValueError):
            packet.bind(b'x', self.fdes)
        packet.read_va = self._genuine_bytes
        self._freeze.read_va = self._genuine_bytes
        for record in ([float(v) for v in self._census[packet.NODE]],
                       tuple(self._census[packet.NODE]), 'abc', [], [True, 0x41c7893]):
            packet.direct_calls = lambda d, t, r=record: (
                r if t == packet.NODE else list(self._census[t]))
            with self.assertRaises(ValueError):
                packet.bind(b'x', self.fdes)

    def test_encoder_refuses_inexact_values(self):
        a = bytes(range(32))
        for fn, args in ((packet.enc_array_len, (1 << 32,)), (packet.enc_array_len, (2.0,)),
                         (packet.enc_array_len, (True,)), (packet.enc_array_len, ('2',)),
                         (packet.enc_uint, (1 << 64,)), (packet.enc_uint, (1.5,)),
                         (packet.enc_uint, (True,)),
                         (packet.enc_leaf, (bytearray(a),)), (packet.enc_leaf, (bytes(31),)),
                         (packet.enc_leaf, ('ab' * 16,)), (packet.enc_leaf, (7,))):
            with self.assertRaises(ValueError):
                fn(*args)
        self.assertEqual(packet.enc_array_len(2), b'\x92')
        self.assertEqual(packet.enc_uint(0x80), b'\xcc\x80')
        self.assertEqual(len(packet.enc_leaf(a)), 68)

    def test_tree_refuses_inexact_shapes(self):
        a = bytes(range(32))
        cyclic = []
        cyclic.append((0, cyclic))
        deep = a
        for _ in range(2000):
            deep = [(0, deep)]
        for tree in (bytearray(a), b'x', ((0, a),), [[0, a]], [(0, a, a)], [5],
                     [(True, a)], [(1.0, a)], [(1 << 64, a)], [(0, 'ab')], [(0, 5)],
                     cyclic, deep):
            with self.assertRaises(ValueError):
                packet.enc_tree(tree)
        self.assertEqual(packet.enc_tree([(0, a), (3, bytes(range(32, 64)))]),
                         packet.enc_tree([(0, a), (3, bytes(range(32, 64)))]))
        self.assertEqual(packet.enc_tree([]), b'\x90')

    def test_call_and_rip_refuse_inexact_arguments(self):
        site, _ = packet.CALLS[0]
        with self.assertRaises(ValueError):
            packet.call_target(b'x', float(site))
        with self.assertRaises(ValueError):
            packet.call_target(bytearray(b'x'), site)
        ssite, _ = packet.SLOT_CALLS[0]
        for args in ((float(ssite), b'\xff\x15', 6), (ssite, bytearray(b'\xff\x15'), 6),
                     (ssite, b'\xff\x15', 3), (ssite, b'\xff\x15', 6.0)):
            with self.assertRaises(ValueError):
                packet.rip_target(b'x', *args)

    def test_render_and_generate_refuse_inexact(self):
        for result in ({'a': float('nan')}, {'a': float('inf')}, {'a': -0.0},
                       {1: 'x'}, {'a': b'x'}, {'a': (1, 2)}):
            with self.assertRaises(ValueError):
                packet.render(result)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaises(ValueError):
            packet.generate(binary='/tmp/nope', output=Path('/tmp/out-x'))
        with self.assertRaises(ValueError):
            packet.generate(binary=Path('/tmp/nope'), output='/tmp/out-x')


if __name__ == '__main__':
    unittest.main()
