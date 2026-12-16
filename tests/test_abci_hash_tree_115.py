"""Node #115 abci hash tree fold and root digest. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import abci_hash_tree_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-abci-hash-tree-115/evidence.json'


class AbciHashTreeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_censuses(self):
        tree = self.result['tree']
        self.assertEqual(tree['slots_relocated_to_it'], ['0x64df500'])
        self.assertEqual(tree['self_calls'], ['0x141a3f1', '0x141a595'])
        self.assertEqual(tree['callers_outside'], ['0x269a829', '0x4e34999', '0x4e35359'])
        self.assertEqual(tree['grow_direct_calls'], ['0x141a6b3'])
        self.assertIn('0x548db1a', self.result['root']['slot_calls'])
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

    def test_leaf_tag_rejected(self):
        # mov byte [rbp], 0 -> 1
        self._rejects(self._patch(0x141a32d + 3, b'\x01'))

    def test_node_tag_rejected(self):
        # mov byte [rbp], 1 -> 0
        self._rejects(self._patch(0x141a74d + 3, b'\x00'))

    def test_skip_sentinel_rejected(self):
        # movabs rcx, 0x8000000000000001 -> ...02 (node loop)
        self._rejects(self._patch(0x141a3c5 + 2, b'\x02'))

    def test_element_size_rejected(self):
        # mov r8d, 0x30 -> 0x28
        self._rejects(self._patch(0x141a6a5 + 2, b'\x28'))

    def test_hasher_size_rejected(self):
        # mov edx, 0x778 -> 0x770
        self._rejects(self._patch(0x141a292 + 1, b'\x70'))

    def test_hex_prefix_rejected(self):
        # mov word [rdi], 0x7830 ("0x") -> 0x5830 ("0X")
        self._rejects(self._patch(0x2eabb62 + 4, b'\x58'))

    def test_hex_table_rejected(self):
        # lowercase 'a' -> 'A'
        self._rejects(self._patch(packet.HEX_TABLE + 10, b'A'))

    def test_root_config_rejected(self):
        # mov dword [rsp+0x28], 0x400 -> 0x500
        self._rejects(self._patch(0x41c5185 + 5, b'\x05'))



class ExactRecordTests(unittest.TestCase):
    """Malformed evidence records are refused cleanly, never credited or leaked."""

    def setUp(self):
        self._saved = {n: getattr(packet, n) for n in
                       ('read_va', 'relative_relocations', 'text', 'direct_calls')}
        base = 0x141a000
        code = bytearray(b'\x90' * 0x1000)
        for va in (0x141a3f1, 0x141a595):
            i = va - base
            code[i:i + 2] = b'\xff\x15'
            code[i + 2:i + 6] = (packet.TREE_SLOT - (va + 6)).to_bytes(4, 'little', signed=True)
        self.code = bytes(code)
        self.base = base

        def genuine_bytes(va, n):
            if va in packet.FIXED:
                return bytes.fromhex(packet.FIXED[va])[:n].ljust(n, b'\x00')
            for v, p, length, t in packet.REFERENCES:
                if v == va:
                    raw = bytearray(length)
                    raw[:len(p)] = p
                    raw[len(p):len(p) + 4] = (t - (va + length)).to_bytes(4, 'little', signed=True)
                    return bytes(raw)[:n]
            return b'x' * n

        self._genuine_bytes = genuine_bytes
        packet.read_va = lambda d, va, n: (
            {packet.HEX_TABLE: b'0123456789abcdef', 0x450102: b'hash error'}[va][:n]
            if va in (packet.HEX_TABLE, 0x450102) else genuine_bytes(va, n))
        packet.relative_relocations = lambda d: dict(packet.RELOCS)
        packet.text = lambda d: (self.base, self.code)
        packet.direct_calls = lambda d, t: {
            packet.GROW[0]: [0x141a6b3], packet.DROP_ITER[0]: [0x141a72d]}[t]
        self.fdes = [{'start': lo, 'end': hi} for lo, hi in
                     (packet.TREE, packet.GROW, packet.DROP_ITER, packet.ROOT_HASH)]

    def tearDown(self):
        for n, v in self._saved.items():
            setattr(packet, n, v)

    def test_genuine_bind(self):
        result = packet.bind(b'x' * 100, [dict(f) for f in self.fdes])
        self.assertEqual(result['tree']['slots_relocated_to_it'], ['0x64df500'])
        self.assertEqual(result['tree']['self_calls'], ['0x141a3f1', '0x141a595'])
        self.assertEqual(result['tree']['grow_direct_calls'], ['0x141a6b3'])

    def test_bind_refuses_inexact_data_and_fdes(self):
        dup = [dict(f) for f in self.fdes] + [dict(self.fdes[0])]
        for data, fdes in (('x', self.fdes), (bytearray(b'x'), self.fdes),
                           (b'x', 'abc'), (b'x', tuple(self.fdes)), (b'x', ['abc']),
                           (b'x', [{'start': packet.TREE[0]}]),
                           (b'x', [{'start': float(packet.TREE[0]), 'end': packet.TREE[1]}]
                            + [dict(f) for f in self.fdes[1:]]),
                           (b'x', [{'start': packet.TREE[0], 'end': float(packet.TREE[1])}]
                            + [dict(f) for f in self.fdes[1:]]),
                           (b'x', dup),
                           (b'x', [dict(f) for f in self.fdes] + [{'start': 10, 'end': 5}]),
                           (b'x', [dict(f) for f in self.fdes[1:]])):
            with self.assertRaises(ValueError):
                packet.bind(data, fdes)

    def test_bind_refuses_inexact_delegated_records(self):
        packet.relative_relocations = lambda d: {**packet.RELOCS, packet.TREE_SLOT: float(packet.TREE[0])}
        with self.assertRaises(ValueError):
            packet.bind(b'x', self.fdes)
        packet.relative_relocations = lambda d: {**packet.RELOCS, 0x999000: packet.TREE[0]}
        with self.assertRaises(ValueError):
            packet.bind(b'x', self.fdes)
        packet.relative_relocations = lambda d: list(packet.RELOCS.items())
        with self.assertRaises(ValueError):
            packet.bind(b'x', self.fdes)
        packet.relative_relocations = lambda d: dict(packet.RELOCS)
        packet.read_va = lambda d, va, n: bytearray(self._genuine_bytes(va, n))
        with self.assertRaises(ValueError):
            packet.bind(b'x', self.fdes)
        packet.read_va = self._saved['read_va']
        for record in ((float(self.base), self.code), (self.base, self.code.decode('latin1')),
                       (self.base, bytearray(self.code)), [self.base, self.code]):
            packet.text = lambda d, r=record: r
            with self.assertRaises(ValueError):
                packet.bind(b'x', self.fdes)
        packet.text = lambda d: (self.base, self.code)
        for calls in ([float(0x141a6b3)], 'abc', (0x141a6b3,)):
            packet.direct_calls = lambda d, t, c=calls: c
            with self.assertRaises(ValueError):
                packet.bind(b'x', self.fdes)

    def test_rip_and_slot_refuse_inexact_arguments(self):
        va, prefix, length, _ = packet.REFERENCES[0]
        for args in ((float(va), prefix, length), (va, '\xff\x15', length),
                     (va, prefix, float(length)), (va, prefix, 3)):
            with self.assertRaises(ValueError):
                packet.rip_target(b'x', *args)
        with self.assertRaises(ValueError):
            packet.slot_calls(b'x', float(packet.TREE_SLOT))
        with self.assertRaises(ValueError):
            packet.fixed(b'x', 0x141a264, 'abc')

    def test_render_refuses_inexact_json(self):
        for result in ({'a': float('nan')}, {'a': float('inf')}, {'a': -0.0},
                       {1: 'x'}, {'a': b'x'}):
            with self.assertRaises(ValueError):
                packet.render(result)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')

    def test_generate_refuses_non_path(self):
        with self.assertRaises(ValueError):
            packet.generate(binary='/tmp/nope', output=Path('/tmp/out-x'))
        with self.assertRaises(ValueError):
            packet.generate(binary=Path('/tmp/nope'), output='/tmp/out-x')

if __name__ == '__main__':
    unittest.main()
