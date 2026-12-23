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



class ExactTypeControls(unittest.TestCase):
    def test_fixed_rip_and_slot_census_require_exact_types(self):
        import struct
        from unittest import mock
        class HexStr(str):
            pass
        with mock.patch.object(packet, 'read_va', lambda data, va, n: b'\x90' * n):
            self.assertIsNone(packet.fixed(b'xx', 0x1000, '9090'))
            for args in ((bytearray(b'xx'), 0x1000, '9090'), (b'xx', True, '9090'),
                         (b'xx', float(0x1000), '9090'), (b'xx', 0x1000, HexStr('9090'))):
                with self.assertRaises(ValueError):
                    packet.fixed(*args)
        raw = b'\xff\x15' + struct.pack('<i', 10)
        with mock.patch.object(packet, 'read_va', lambda data, va, n: raw):
            self.assertEqual(packet.rip_target(b'xx', 0x1000, b'\xff\x15', 6), 0x1010)
            for args in ((bytearray(b'xx'), 0x1000, b'\xff\x15', 6),
                         (b'xx', float(0x1000), b'\xff\x15', 6),
                         (b'xx', 0x1000, bytearray(b'\xff\x15'), 6),
                         (b'xx', 0x1000, b'\xff\x15', 6.0)):
                with self.assertRaises(ValueError):
                    packet.rip_target(*args)
        code = b'\xff\x15' + struct.pack('<i', 0x100 - 6)
        with mock.patch.object(packet, 'text', lambda data: (0, code)):
            self.assertEqual(packet.slot_calls(b'xx', 0x100), [0])
            for args in ((bytearray(b'xx'), 0x100), (b'xx', float(0x100)), (b'xx', True)):
                with self.assertRaises(ValueError):
                    packet.slot_calls(*args)


import struct
from unittest import mock


class TruncatedInputRegressionTests(unittest.TestCase):
    def test_rip_target_refuses_short_reads(self):
        raw6 = b'\xff\x15' + struct.pack('<i', 10)
        with mock.patch.object(packet, 'read_va', lambda d, va, n: raw6):
            self.assertEqual(packet.rip_target(b'xx', 0x1000, b'\xff\x15', 6), 0x1000 + 6 + 10)
        with mock.patch.object(packet, 'read_va', lambda d, va, n: raw6[:5]):
            with self.assertRaises(ValueError):
                packet.rip_target(b'xx', 0x1000, b'\xff\x15', 5)
        with mock.patch.object(packet, 'read_va', lambda d, va, n: b'\xff\x15\x0a'):
            with self.assertRaises(ValueError):
                packet.rip_target(b'xx', 0x1000, b'\xff\x15', 6)

    def test_fixed_refuses_empty_expectation(self):
        with mock.patch.object(packet, 'read_va', lambda d, va, n: b'\x90' * n):
            with self.assertRaises(ValueError):
                packet.fixed(b'xx', 0x1000, '')

    def _bind(self, fdes):
        with mock.patch.object(packet, 'fixed', lambda *a: None), \
                mock.patch.object(packet, 'rip_target', lambda d, va, p, l: next(x[3] for x in packet.REFERENCES if x[0] == va)), \
                mock.patch.object(packet, 'relative_relocations', lambda d: dict(packet.RELOCS)), \
                mock.patch.object(packet, 'read_va', lambda d, va, n: b'0123456789abcdef' if va == packet.HEX_TABLE else b'hash error'), \
                mock.patch.object(packet, 'slot_calls', lambda d, s: []), \
                mock.patch.object(packet, 'direct_calls', lambda d, t: []):
            return packet.bind(b'xx', fdes)

    def test_bind_validates_reached_fde_records(self):
        good = [{'start': lo, 'end': hi} for lo, hi in (packet.TREE, packet.GROW, packet.DROP_ITER, packet.ROOT_HASH)]
        self.assertEqual(self._bind(good)['task'], 'RE-008')
        # Records after every pair has matched are never reached by the scan.
        self.assertEqual(self._bind(good + [{'end': 1}])['task'], 'RE-008')
        for bad in ([{'end': 1}] + good,
                    [{'start': float(packet.TREE[0]), 'end': packet.TREE[1]}] + good[1:], None):
            with self.assertRaises(ValueError):
                self._bind(bad)

    def test_respelled_fde_fields_refuse(self):
        # A str-subclass key hash-equal to 'start'/'end' in an
        # fde record supplied that field to bind() through dict
        # lookup. Exact stored keys behave the same.
        class Resp(str):
            pass

        def respell(record, field):
            record = dict(record)
            record[Resp(field)] = record.pop(field)
            return record

        good = [{'start': lo, 'end': hi} for lo, hi in (packet.TREE, packet.GROW, packet.DROP_ITER, packet.ROOT_HASH)]
        self.assertEqual(self._bind(good)['task'], 'RE-008')
        with self.assertRaises(ValueError):
            self._bind([respell(good[0], 'start')] + good[1:])
        with self.assertRaises(ValueError):
            self._bind([respell(good[0], 'end')] + good[1:])

    def test_render_rejects_fabricated_values(self):
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        for bad in ({'a': b'x'}, {1: 'a'}, {'a': 1.5}, {'a': [{'b': b'x'}]}):
            with self.assertRaises(ValueError):
                packet.render(bad)

    def test_render_refuses_non_dict(self):
        with self.assertRaises(ValueError):
            packet.render(5)


class AbciHashTreeRenderCycleTest(unittest.TestCase):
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


class AbciHashTreeSurrogateRenderTest(unittest.TestCase):
    def test_render_refuses_surrogate_text(self):
        # Exact str keys/values were accepted without a UTF-8
        # check, so a lone surrogate rendered as the invalid
        # JSON escape for U+D800 instead of refusing.
        self.assertEqual(packet.render({'a': 'x'}),
                         b'{\n  "a": "x"\n}\n')
        for bad in ({'a': '\ud800'}, {'\ud800': 1}, {'a': ['\udfff']}):
            with self.assertRaises(ValueError):
                packet.render(bad)


if __name__ == '__main__':
    unittest.main()
