"""Node #115 engine value flag +0x46d, its source and the two step results. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import abci_dual_step_flag_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-abci-dual-step-flag-115/evidence.json'


class AbciDualStepFlagTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_flag_paths(self):
        census = self.result['direct_call_census']
        self.assertEqual(census['0x56141f0'], ['0x5a08485'])
        self.assertEqual(census['0x56150d0'], ['0x5a08ce5'])
        self.assertEqual(census['0x5a08f80'], ['0x5a6c5f8'])
        self.assertIn('constant 0', self.result['flag_source']['value'])
        self.assertFalse(self.result['results_in_run']['compared'])
        self.assertEqual(self.result['flag_in_steps']['hour_buckets'], [h // 3 for h in range(24)])
        self.assertEqual(self.result['sha256'], packet.SHA256)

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

    def test_flag_offset_rejected(self):
        # movzx ebp, byte [r14+0x46d] -> [r14+0x46e]
        self._rejects(self._patch(0x5a0836d + 4, b'\x6e'))

    def test_bucket_divisor_rejected(self):
        # imul ecx, ecx, 0xab -> 0xac
        self._rejects(self._patch(0x5a083bc + 2, b'\xac'))

    def test_body_flag_mask_rejected(self):
        # and esi, 1 -> and esi, 3
        self._rejects(self._patch(0x561f9d8 + 2, b'\x03'))

    def test_body_skip_rejected(self):
        # test esi, esi; je -> jne
        self._rejects(self._patch(0x4d98c63 + 1, b'\x85'))

    def test_tar_text_rejected(self):
        self._rejects(self._patch(packet.TAR_TEXT[0], b'x'))

    def test_poller_read_offset_rejected(self):
        # movzx eax, byte [rbx+0xb00] -> [rbx+0xb01]
        self._rejects(self._patch(0x2aebfa6 + 3, b'\x01'))

    def test_b_engine_flag_rejected(self):
        # mov byte [rsp+0x16ad], 0 -> 1
        self._rejects(self._patch(0x5a6c157 + 7 - 1, b'\x01'))

    def test_setter_zero_rejected(self):
        # #5892 build run: mov byte [rbx+0xa8], 0 -> 1
        self._rejects(self._patch(0x2aebb5c + 6, b'\x01'))



class ExactRecordTests(unittest.TestCase):
    """Malformed evidence records must be refused cleanly, never credited or leaked."""

    def _fdes(self):
        return [{'start': packet.STEP_A, 'end': packet.STEP_A + 0x85c, 'index': 1, 'section': '.text'},
                {'start': packet.STEP_B, 'end': packet.STEP_B + 0x85c, 'index': 2, 'section': '.text'}]

    def _bind_patches(self):
        from unittest.mock import patch
        targets = {va: t for va, _p, _l, t in packet.REFERENCES}
        reads = {(va, len(text)): text for va, text in (packet.TAR_TEXT, packet.PRUNE_TEXT, packet.SLOW_NAME)}
        reads[(packet.TAR_TEXT[0] - 1, 1)] = bytes([len(packet.TAR_TEXT[1])])
        reads[(packet.PRUNE_TEXT[0] - 1, 1)] = bytes([len(packet.PRUNE_TEXT[1])])
        calls = {packet.SPAWN_A: [0x5a08485], packet.SPAWN_B: [0x5a08ce5], packet.STEP_A: [0x5a0901f], packet.STEP_B: [0x5a6c16a], packet.WRAP_A: [0x5a6c5f8]}
        setter = {'setter_bytes': {'0x18': 'constant 0', '0x23': 'argument 0x0 = 0'}}
        return [patch.object(packet, 'fixed', lambda data, va, expect: None),
                patch.object(packet, 'rip_target', lambda data, va, prefix, length: targets[va]),
                patch.object(packet, 'relative_relocations', lambda data: dict(packet.RELOCS)),
                patch.object(packet, 'read_va', lambda data, va, size: reads[(va, size)]),
                patch.object(packet, 'direct_calls', lambda data, t: calls[t]),
                patch.object(packet.output_flags_path_115, 'bind', lambda data: setter)]

    def test_genuine_records_still_pass(self):
        patches = self._bind_patches()
        for p in patches: p.start()
        try:
            result = packet.bind(b'x', self._fdes())
        finally:
            for p in patches: p.stop()
        self.assertEqual(result['flag_in_steps']['hour_buckets'], [h // 3 for h in range(24)])
        self.assertEqual(packet.hour_bucket(23), 7)
        self.assertIn(b'"a": 1', packet.render({'a': 1}))

    def test_alias_records_are_refused(self):
        with self.assertRaises(ValueError):
            packet.hour_bucket(True)
        with self.assertRaises(ValueError):
            packet.hour_bucket(-1)
        with self.assertRaises(ValueError):
            packet.hour_bucket(256)
        patches = self._bind_patches()
        for p in patches: p.start()
        try:
            with self.assertRaises(ValueError):
                packet.bind(bytearray(b'x'), self._fdes())
            with self.assertRaises(ValueError):
                packet.bind(b'x', tuple(self._fdes()))
            with self.assertRaises(ValueError):
                packet.bind(b'x', [{'start': float(packet.STEP_A), 'end': packet.STEP_A + 0x85c}])
        finally:
            for p in patches: p.stop()
        with self.assertRaises(ValueError):
            packet.render({'a': float('nan')})

    def test_malformed_records_refuse_cleanly(self):
        with self.assertRaises(ValueError):
            packet.hour_bucket(1.5)
        patches = self._bind_patches()
        for p in patches: p.start()
        try:
            with self.assertRaises(ValueError):
                packet.bind(b'x', [{'start': 1}])
            with self.assertRaises(ValueError):
                packet.bind(b'x', 'x')
        finally:
            for p in patches: p.stop()
        from unittest.mock import patch
        with patch.object(packet, 'fixed', lambda data, va, expect: None), \
             patch.object(packet, 'rip_target', lambda data, va, prefix, length: {v: t for v, _p, _l, t in packet.REFERENCES}[va]), \
             patch.object(packet, 'relative_relocations', lambda data: []):
            with self.assertRaises(ValueError):
                packet.bind(b'x', self._fdes())
        with patch.object(packet, 'fixed', lambda data, va, expect: None), \
             patch.object(packet, 'rip_target', lambda data, va, prefix, length: {v: t for v, _p, _l, t in packet.REFERENCES}[va]), \
             patch.object(packet, 'relative_relocations', lambda data: dict(packet.RELOCS)), \
             patch.object(packet, 'read_va', lambda data, va, size: {(v, len(t)): t for v, t in (packet.TAR_TEXT, packet.PRUNE_TEXT, packet.SLOW_NAME)}[(va, size)] if size > 1 else b''), \
             patch.object(packet, 'direct_calls', lambda data, t: []), \
             patch.object(packet.output_flags_path_115, 'bind', lambda data: {'setter_bytes': {'0x18': 'constant 0'}}):
            with self.assertRaises(ValueError):
                packet.bind(b'x', self._fdes())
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
