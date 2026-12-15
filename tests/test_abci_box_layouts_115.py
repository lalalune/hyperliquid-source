"""Node #115 abci box layouts differing by a 0xb70-byte insertion. Mutations stay in a copied image."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import abci_box_layouts_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-abci-box-layouts-115/evidence.json'


class AbciBoxLayoutsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_pairs(self):
        p = self.result['pairs']
        self.assertEqual(p['step']['shifted_box_offsets_a'], ['0xb9a', '0x10e8', '0x10f0', '0x2c20', '0x39c8'])
        self.assertEqual(p['freeze_setter']['shifted_box_offsets_a'], ['0x10e8', '0x10f0'])
        self.assertEqual(p['dispatcher']['counts']['field'], 175)
        self.assertIn(['0x54c9a90', '0x54c9b80'], [list(x) for x in p['dispatcher']['paired_functions']])
        self.assertEqual(self.result['shifted_offset_range_a'], ['0x7c0', '0x42af'])
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

    def test_committed_packet_matches(self):
        self.assertEqual(packet.render(self.result), PACKET.read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(packet.main(['--out', tmp, '--check']), 0)

    def _offset(self, va):
        sec = next(s for s in sections(self.data)
                   if s['type'] != 8 and s['address'] <= va < s['address'] + s['size'])
        return sec['offset'] + va - sec['address']

    def _patch(self, va, new):
        broken = bytearray(self.data)
        off = self._offset(va)
        broken[off:off + len(new)] = new
        return bytes(broken)

    def _rejects(self, data):
        with self.assertRaises(ValueError):
            packet.bind(data, self.fdes)

    def test_sibling_setter_offset_rejected(self):
        # mov qword [rsi+0x10e8], 1 -> [rsi+0x10e0]
        self._rejects(self._patch(0x54c9af2 + 3, b'\xe0'))

    def test_step_shift_rejected(self):
        # first differing disp in 0x5a08720 moves by 8: no longer a 0xb70 shift
        a0, b0, n = packet.PAIRS['step']
        r = packet.classify(self.data, a0, b0, n, {f['start'] for f in self.fdes})
        s, va, vb = r['field'][0]
        self._rejects(self._patch(b0 + s, struct.pack('<i', vb + 8)))

    def test_dispatcher_exception_rejected(self):
        # add rbx, 0x7c0 -> 0x7c8
        self._rejects(self._patch(0x53a0da6 + 3, b'\xc8'))

    def test_box_size_rejected(self):
        # mov edi, 0x4e38 -> 0x4e40
        self._rejects(self._patch(0x548d82f + 1, b'\x40'))

    def test_insert_offset_rejected(self):
        # lea rdi, [rsp+0x7e0] -> [rsp+0x7e8]
        self._rejects(self._patch(0x548d6f5 + 4, b'\xe8'))

    def test_insert_length_rejected(self):
        # mov edx, 0xb70 -> 0xb78
        self._rejects(self._patch(0x548d6fd + 1, b'\x78'))

    def test_old_box_free_rejected(self):
        # mov esi, 0x42c8 -> 0x42d0
        self._rejects(self._patch(0x548d858 + 1, b'\xd0'))

    def test_setter_call_rejected(self):
        # retarget the sibling setter's only call by one byte
        raw = self.data[self._offset(0x538e830):self._offset(0x538e830) + 5]
        rel = struct.unpack_from('<i', raw, 1)[0]
        self._rejects(self._patch(0x538e831, struct.pack('<i', rel + 0x10)))



class ExactRecordTests(unittest.TestCase):
    """Malformed evidence records must be refused cleanly, never credited or leaked."""

    def _reads(self):
        reads = {(va, len(h) // 2): bytes.fromhex(h) for va, h in packet.FIXED.items()}
        for va in packet.ALLOC_CALLS:
            reads[(va, 6)] = b'\xff\x15' + struct.pack('<i', packet.ALLOC_SLOT - (va + 6))
        return reads

    def _classify(self, data, a0, b0, length, starts):
        name = next(n for n, (a, b, _l) in packet.PAIRS.items() if a == a0)
        exp = packet.EXPECTED[name]
        out = {'field': [(0, 0x7c0, 0x7c0 + packet.SHIFT)] + [(16 + i * 16, 0x1000 + i * 8, 0x1000 + i * 8 + packet.SHIFT) for i in range(exp['field'] - 1)],
               'same': [(0, 0x100000 + i * 8, 0x100000 + i * 8 + a0 - b0) for i in range(exp['same'])],
               'pair': [(0, 0x1000000, 0x1004000) for _ in range(exp['pair'])],
               'table': [(0, 0x900100, 0x900200) for _ in range(exp['table'])],
               'other': list(packet.DISPATCHER_OTHER) if name == 'dispatcher' else []}
        return out

    def _fdes(self):
        fdes = []
        for a0, b0, length in packet.PAIRS.values():
            fdes.append({'start': a0, 'end': a0 + length, 'index': 1, 'section': '.text'})
            fdes.append({'start': b0, 'end': b0 + length, 'index': 2, 'section': '.text'})
        return fdes

    def _bind_patches(self):
        from unittest.mock import patch
        reads = self._reads()
        calls = {0x54c9a90: [0x538e830], 0x54c9b80: [0x5399650], 0x5a07ec0: [0x5a0901f], 0x5a08720: [0x5a6c16a], 0x548ce30: [0x5a6c096]}
        return [patch.object(packet, 'read_va', lambda data, va, size: reads[(va, size)]),
                patch.object(packet, 'classify', self._classify),
                patch.object(packet, 'direct_calls', lambda data, t: calls[t])]

    def test_genuine_records_still_pass(self):
        patches = self._bind_patches()
        for p in patches: p.start()
        try:
            result = packet.bind(b'x', self._fdes())
        finally:
            for p in patches: p.stop()
        self.assertEqual(result['shifted_offset_range_a'][0], '0x7c0')
        self.assertEqual(result['pairs']['dispatcher']['counts']['field'], 175)
        self.assertIn(b'"a": 1', packet.render({'a': 1}))
        self.assertIn(b'"t": [', packet.render({'t': (1, 'x')}))

    def test_genuine_classify_still_passes(self):
        from unittest.mock import patch
        import elf_index
        a0, b0 = 0x1000, 0x2000
        seg_a = bytearray(64); seg_b = bytearray(64)
        seg_a[8:12] = struct.pack('<i', 0x7c0); seg_b[8:12] = struct.pack('<i', 0x7c0 + packet.SHIFT)
        segs = {a0: bytes(seg_a), b0: bytes(seg_b)}
        rows = [{'name': '.text', 'address': 0, 'size': 0x10000}, {'name': '.rodata', 'address': 0x900000, 'size': 0x1000}]
        with patch.object(packet, 'read_va', lambda data, va, size: segs[va][:size]), \
             patch.object(elf_index, 'sections', lambda data: rows):
            out = packet.classify(b'x', a0, b0, 64, {a0, b0})
        self.assertEqual(out['field'], [(8, 0x7c0, 0x7c0 + packet.SHIFT)])

    def test_alias_records_are_refused(self):
        patches = self._bind_patches()
        for p in patches: p.start()
        try:
            with self.assertRaises(ValueError):
                packet.bind(bytearray(b'x'), self._fdes())
            with self.assertRaises(ValueError):
                packet.bind(b'x', tuple(self._fdes()))
            fdes = self._fdes(); fdes[0] = {'start': float(fdes[0]['start']), 'end': fdes[0]['end']}
            with self.assertRaises(ValueError):
                packet.bind(b'x', fdes)
            with self.assertRaises(ValueError):
                packet.bind(b'x', self._fdes() + [dict(self._fdes()[0])])
        finally:
            for p in patches: p.stop()
        with self.assertRaises(ValueError):
            packet.classify(b'x', float(0x1000), 0x2000, 64, {0x1000})
        with self.assertRaises(ValueError):
            packet.classify(b'x', 0x1000, 0x2000, 64, [0x1000])
        with self.assertRaises(ValueError):
            packet.fixed(b'x', 0x54c9af2, b'48c7')
        with self.assertRaises(ValueError):
            packet.render({'a': float('nan')})

    def test_malformed_records_refuse_cleanly(self):
        from unittest.mock import patch
        import elf_index
        patches = self._bind_patches()
        for p in patches: p.start()
        try:
            with self.assertRaises(ValueError):
                packet.bind(b'x', [{'start': 1}])
            with self.assertRaises(ValueError):
                packet.bind(b'x', 'x')
        finally:
            for p in patches: p.stop()
        with patch.object(packet, 'read_va', lambda data, va, size: bytes(size - 1)):
            with self.assertRaises(ValueError):
                packet.classify(b'x', 0x1000, 0x2000, 64, {0x1000})
        with patch.object(packet, 'read_va', lambda data, va, size: bytes(size)), \
             patch.object(elf_index, 'sections', lambda data: [{'name': '.text', 'address': 0, 'size': 1}]):
            with self.assertRaises(ValueError):
                packet.classify(b'x', 0x1000, 0x2000, 64, {0x1000})
        with self.assertRaises(ValueError):
            packet.main([123])

    def test_serializer_exactness(self):
        with self.assertRaises(ValueError):
            packet.render({1: 'x'})
        with self.assertRaises(ValueError):
            packet.render({'a': b'x'})
        with self.assertRaises(ValueError):
            packet.render(None)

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
