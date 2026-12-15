"""Node #115 abci digest hash (BLAKE3) and its input builder. Mutations stay in a copied image."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import abci_digest_hash_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-abci-digest-hash-115/evidence.json'


class AbciDigestHashTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_blake3(self):
        b3 = self.result['hash_fn']['blake3']
        self.assertIn('13 Location refs', b3['update'])
        self.assertIn('0x6a09e667', b3['iv'])
        self.assertEqual(self.result['digest_fn']['location'], 'l1/src/abci/abci_hash.rs:28:37')
        self.assertEqual(self.result['digest_fn']['direct_callers'], ['0x5a07fce'])
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

    def test_builder(self):
        build = self.result['build_fn']
        self.assertEqual(build['r15_lea_rax_entries_before_alloc'], 73)
        self.assertTrue(build['slots'].startswith('59 x 0x18'))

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

    def test_iv_rejected(self):
        # first IV word 0x6a09e667 -> 0x6a09e666
        self._rejects(self._patch(packet.IV, struct.pack('<I', 0x6a09e666)))

    def test_platform_rejected(self):
        # mov al, 4 -> mov al, 5
        self._rejects(self._patch(0x160beff + 1, b'\x05'))

    def test_update_slot_rejected(self):
        # call [slot 0x64df510] -> [slot 0x64df518]
        self._rejects(self._patch(0x41c5387 + 2, struct.pack('<i', 0x231a183 + 8)))

    def test_blake3_path_rejected(self):
        # blake3/src/lib.rs -> blake4
        self._rejects(self._patch(packet.BLAKE3_LIB[0] + len(b'/home/ubuntu/hl/code_Mainnet/z_vendor/blake'), b'4'))

    def test_location_line_rejected(self):
        # abci_hash.rs:28 -> :29
        self._rejects(self._patch(packet.ABCI_HASH_LOC + 16, b'\x1d'))

    def test_height_offset_rejected(self):
        # mov rax, [r15+0x28] -> [r15+0x30]
        self._rejects(self._patch(0x548dbc7 + 3, b'\x30'))

    def test_slot_count_rejected(self):
        # cap 0x3b -> 0x3c
        self._rejects(self._patch(0x4e352fd + 5, b'\x3c'))

    def test_parts_result_rejected(self):
        # cmp al, 4 -> cmp al, 5
        self._rejects(self._patch(0x4e35329 + 1, b'\x05'))



class ExactRecordTests(unittest.TestCase):
    """Malformed evidence records must be refused cleanly, never credited or leaked."""

    def _lea_segment(self):
        seg = bytearray(0x1000)
        for i in range(13):
            va = packet.UPDATE + 0x10 + i * 16
            seg[0x10 + i * 16:0x10 + i * 16 + 7] = b'\x48\x8d\x05' + struct.pack('<i', 0x64e0000 - (va + 7))
        return bytes(seg)

    def _bind_patches(self):
        from unittest.mock import patch
        rel = dict(packet.SLOTS)
        rel[packet.ABCI_HASH_LOC] = 0x444100
        rel[0x64e0000] = packet.BLAKE3_LIB[0]
        reads = {(packet.IV, 32): struct.pack('<8I', *packet.BLAKE3_IV),
                 (packet.BLAKE3_LIB[0], len(packet.BLAKE3_LIB[1])): packet.BLAKE3_LIB[1],
                 (packet.LOG[0], len(packet.LOG[1])): packet.LOG[1],
                 (packet.ABCI_HASH_LOC + 8, 16): struct.pack('<QII', 24, 28, 37),
                 (0x444100, 24): b'l1/src/abci/abci_hash.rs'}
        calls = {packet.DIGEST: [0x5a07fce], packet.BUILD: [0x4e46129, 0x4e461c9], packet.HASH: [0x548db1a]}
        return [patch.object(packet, 'fixed', lambda data, va, expect: None),
                patch.object(packet, 'rip_target', lambda data, va, prefix, length: dict((v, t) for v, _p, _l, t in packet.REFERENCES)[va]),
                patch.object(packet, 'relative_relocations', lambda data: rel),
                patch.object(packet, 'read_va', lambda data, va, size: reads[(va, size)]),
                patch.object(packet, 'direct_calls', lambda data, fn: calls[fn]),
                patch.object(packet, 'lea_refs', lambda data, s, e, t: 13),
                patch.object(packet, 'field_table', lambda data: [0x7c0 + i * 8 for i in range(73)]),
                patch.object(packet, 'preset_slots', lambda data: 59)]

    def test_genuine_records_still_pass(self):
        from unittest.mock import patch
        seg = self._lea_segment()
        with patch.object(packet, 'text', lambda data: (packet.UPDATE, seg)):
            self.assertEqual(packet.lea_refs(b'x', packet.UPDATE, packet.UPDATE + 0x1000, {0x64e0000}), 13)
        table_seg = bytearray(0x4e35155 - 0x4e34d06)
        for i in range(72):
            table_seg[16 + i * 15:16 + i * 15 + 7] = b'\x49\x8d\x87' + struct.pack('<i', 0x7c0 + i * 8)
        table_seg[0:7] = b'\x49\x8d\x87' + struct.pack('<i', 0x7c0)
        with patch.object(packet, 'text', lambda data: (0x4e34d06, bytes(table_seg))):
            self.assertEqual(len(packet.field_table(b'x')), 73)
        slot_seg = bytearray(0x4e352fd - 0x4e35173)
        for i in range(59):
            slot_seg[8 + i * 6:8 + i * 6 + 4] = b'\x4c\x89\x60\x00'
        with patch.object(packet, 'text', lambda data: (0x4e35173, bytes(slot_seg))):
            self.assertEqual(packet.preset_slots(b'x'), 59)
        patches = self._bind_patches()
        for p in patches: p.start()
        try:
            result = packet.bind(b'x', [{'start': packet.UPDATE, 'end': packet.UPDATE + 0x1000}])
        finally:
            for p in patches: p.stop()
        self.assertEqual(result['build_fn']['r15_lea_rax_entries_before_alloc'], 73)
        self.assertIn(b'"a": 1', packet.render({'a': 1}))

    def test_alias_records_are_refused(self):
        from unittest.mock import patch
        seg = self._lea_segment()
        with patch.object(packet, 'text', lambda data: (packet.UPDATE, seg)):
            with self.assertRaises(ValueError):
                packet.lea_refs(bytearray(b'x'), packet.UPDATE, packet.UPDATE + 16, {0x64e0000})
            with self.assertRaises(ValueError):
                packet.lea_refs(b'x', packet.UPDATE, packet.UPDATE + 16, [0x64e0000])
            with self.assertRaises(ValueError):
                packet.lea_refs(b'x', packet.UPDATE, packet.UPDATE + 0x1000, {float(0x64e0000)})
            with self.assertRaises(ValueError):
                packet.lea_refs(b'x', packet.UPDATE - 7, packet.UPDATE, {1})
        patches = self._bind_patches()
        for p in patches: p.start()
        try:
            with self.assertRaises(ValueError):
                packet.bind(b'x', ({'start': packet.UPDATE, 'end': packet.UPDATE + 0x1000},))
            with self.assertRaises(ValueError):
                packet.bind(b'x', [{'start': float(packet.UPDATE), 'end': packet.UPDATE + 0x1000}])
            with self.assertRaises(ValueError):
                packet.bind(b'x', [{'start': packet.UPDATE, 'end': packet.UPDATE + 16}, {'start': packet.UPDATE, 'end': packet.UPDATE + 0x1000}])
        finally:
            for p in patches: p.stop()
        with self.assertRaises(ValueError):
            packet.render({'a': float('nan')})

    def test_malformed_records_refuse_cleanly(self):
        patches = self._bind_patches()
        for p in patches: p.start()
        try:
            with self.assertRaises(ValueError):
                packet.bind(b'x', [{'start': packet.UPDATE}])
            with self.assertRaises(ValueError):
                packet.bind(b'x', [{'start': 1, 'end': 2}])
            with self.assertRaises(ValueError):
                packet.bind(b'x', 'x')
        finally:
            for p in patches: p.stop()
        from unittest.mock import patch
        with patch.object(packet, 'fixed', lambda data, va, expect: None), \
             patch.object(packet, 'rip_target', lambda data, va, prefix, length: dict((v, t) for v, _p, _l, t in packet.REFERENCES)[va]), \
             patch.object(packet, 'relative_relocations', lambda data: dict(packet.SLOTS)):
            with self.assertRaises(ValueError):
                packet.bind(b'x', [{'start': packet.UPDATE, 'end': packet.UPDATE + 0x1000}])
        with self.assertRaises(ValueError):
            packet.main([123])

    def test_serializer_exactness(self):
        with self.assertRaises(ValueError):
            packet.render({1: 'x'})
        with self.assertRaises(ValueError):
            packet.render({'a': (1, 2)})
        with self.assertRaises(ValueError):
            packet.render({'a': b'x'})

    def test_generate_records_are_validated(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                packet.generate('binary', Path(tmp))
            with patch.object(packet, 'manifest_item', lambda root, rel: {}), \
                 patch.object(packet, 'check', lambda p, i: None):
                with self.assertRaises(ValueError):
                    packet.generate(Path(tmp) / 'bin', Path(tmp))
            binp = Path(tmp) / 'bin'; binp.write_bytes(b'x')
            with patch.object(packet, 'manifest_item', lambda root, rel: {'sha256': packet.SHA256}), \
                 patch.object(packet, 'check', lambda p, i: None), \
                 patch.object(packet, 'fde_extents', lambda data: (None, 'x', None)):
                with self.assertRaises(ValueError):
                    packet.generate(binp, Path(tmp) / 'out')

if __name__ == '__main__':
    unittest.main()
