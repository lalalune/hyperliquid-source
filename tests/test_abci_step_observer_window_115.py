"""Node #115 shared value observer: 30-second window, constructor and x50 flag. Mutations stay in a copied image."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
import abci_step_observer_window_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-abci-step-observer-window-115/evidence.json'


class AbciStepObserverWindow115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_window_shape(self):
        win = self.result['observer_window']
        self.assertEqual(win['window']['start_va'], '0x15478e8')
        self.assertEqual(win['deadline']['on_failure']['tuple'], [2147473118, 86399, 999999999])
        self.assertEqual(win['mean']['epsilon']['value'], -1e-15)
        tests = win['deadline']['range_tests']
        self.assertEqual(tests['test_2']['kept_half_open_interval'][1], 86400 * 2 ** 31)
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

    def test_constructor_and_flag(self):
        ctor = self.result['constructor']
        self.assertEqual(ctor['fde'], {'start_va': '0x1548bb0', 'end_va': '0x1548f3d'})
        self.assertEqual(ctor['initial']['+0x220']['value'], 30.0)
        self.assertEqual(ctor['initial']['+0x1f8'], 2000)
        self.assertEqual(ctor['initial']['+0x25c'], 0)
        self.assertEqual(ctor['slot']['slot_calls'], 35)
        self.assertEqual(ctor['slot']['direct_calls'], 0)
        flag = self.result['flag_25c']
        self.assertEqual(len(flag['set_to_1_after_constructor']), 5)
        self.assertEqual(len(flag['byte_store_census']), 8)

    def test_committed_packet_matches(self):
        self.assertEqual(packet.render(self.result), PACKET.read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(packet.main(['--out', tmp, '--check']), 0)

    def _patch(self, va, new):
        broken = bytearray(self.data)
        off, old = packet.read_va(self.data, va, len(new))
        self.assertEqual(len(old), len(new))
        broken[off:off + len(new)] = new
        return bytes(broken)

    def _rejects(self, data):
        with self.assertRaises(ValueError):
            packet.bind(data, self.fdes)

    def test_window_length_rejected(self):
        # movabs rax, 30.0 -> 31.0 (0x403f000000000000)
        self._rejects(self._patch(0x1548de2 + 8, b'\x3f'))

    def test_sample_limit_rejected(self):
        # +0x1f8 = 2000 -> 2001
        self._rejects(self._patch(0x1548d56 + 7, b'\xd1'))

    def test_constructor_flag_value_rejected(self):
        # +0x25c = 0 -> 1
        self._rejects(self._patch(0x1548e0a + 7, b'\x01'))

    def test_strict_compare_rejected(self):
        # jb ROLLOVER -> jbe (deadline equal to now would roll over)
        self._rejects(self._patch(0x1547a74, b'\x76'))

    def test_rollover_start_offset_rejected(self):
        # mov [rbx+0x228], edi -> mov [rbx+0x220], edi
        self._rejects(self._patch(0x1547a87 + 2, b'\x20'))

    def test_vector_reset_rejected(self):
        # +0x68 = 8 -> 16
        self._rejects(self._patch(0x1547ad0 + 4, b'\x10'))

    def test_mean_divide_rejected(self):
        # divsd -> mulsd
        self._rejects(self._patch(0x1547b81 + 2, b'\x59'))

    def test_max_tuple_rejected(self):
        self._rejects(self._patch(packet.MAX_TUPLE + 4, struct.pack('<I', 86398)))

    def test_flag_setter_value_rejected(self):
        # the first setter writes 1 -> 2
        self._rejects(self._patch(0x16eeeca + 7, b'\x02'))

    def test_extra_flag_store_rejected(self):
        pad = packet.OBSERVER_END
        _, run = packet.read_va(self.data, pad, 8)
        if run != b'\xcc' * 8:
            self.skipTest('no int3 padding after the observer FDE')
        # mov byte [r14+0x25c], 1 in the padding
        self._rejects(self._patch(pad, bytes.fromhex('41c6865c02000001')))

    def test_extra_constructor_call_rejected(self):
        pad = packet.OBSERVER_END
        _, run = packet.read_va(self.data, pad, 6)
        if run != b'\xcc' * 6:
            self.skipTest('no int3 padding after the observer FDE')
        disp = packet.CTOR_SLOT - (pad + 6)
        self._rejects(self._patch(pad, b'\xff\x15' + struct.pack('<i', disp)))


class ExactRecordTests(unittest.TestCase):
    """Malformed evidence records must be refused cleanly, never credited or leaked."""

    def _genuine(self):
        def sec(name, typ, addr, off, size):
            return {'name': name, 'type': typ, 'flags': 6, 'address': addr, 'offset': off, 'size': size}
        secs = [sec('.rodata', 1, 0x400000, 0, 0x80000), sec('.text', 1, 0x1500000, 0x80000, 0x4700000),
                sec('.rela.dyn', 4, 0x6600000, 0x4780000, 144)]
        data = bytearray(0x4780000 + 144)
        def put(va, b):
            for s in secs:
                if s['address'] <= va < s['address'] + s['size'] and s['name'] in ('.rodata', '.text'):
                    o = s['offset'] + va - s['address']; data[o:o + len(b)] = b; return
            raise AssertionError(hex(va))
        for va, prefix, length, target in packet.REFERENCES:
            put(va, prefix + struct.pack('<i', target - (va + length)))
        for va, h in packet.OBSERVER_FIXED.items():
            put(va, bytes.fromhex(h))
        for va, h in packet.CTOR_FIXED.items():
            put(va, bytes.fromhex(h))
        put(packet.MAX_TUPLE, struct.pack('<3I', 2147473118, 86399, 999999999))
        put(packet.EPSILON, struct.pack('<d', -1e-15))
        for rdi_va, rdi_bytes, call_va, store_va, store_bytes, zero, eight in packet.FLAG_SETTERS:
            put(rdi_va, bytes.fromhex(rdi_bytes)); put(store_va, bytes.fromhex(store_bytes))
            put(zero[0], bytes.fromhex(zero[1])); put(eight[0], bytes.fromhex(eight[1]))
            put(eight[2], bytes.fromhex(eight[3]))
            put(call_va, b'\xff\x15' + struct.pack('<i', packet.CTOR_SLOT - (call_va + 6)))
        for i in range(30):
            va = 0x1600000 + i * 0x1000
            put(va, b'\xff\x15' + struct.pack('<i', packet.CTOR_SLOT - (va + 6)))
        for va in packet.OTHER_FLAG_STORES:
            put(va, bytes.fromhex('41c6865c02000000'))
        for i, (va, tgt) in enumerate(packet.SLOTS.items()):
            data[0x4780000 + 24 * i:0x4780000 + 24 * i + 24] = struct.pack('<QQq', va, 8, tgt)
        fdes = [{'start': packet.OBSERVER, 'end': packet.OBSERVER_END},
                {'start': packet.CTOR, 'end': packet.CTOR_END}]
        return bytes(data), secs, fdes

    def _patched(self, secs):
        from unittest.mock import patch
        return patch.object(packet, 'sections', lambda data: secs)

    def test_genuine_records_still_pass(self):
        data, secs, fdes = self._genuine()
        with self._patched(secs):
            result = packet.bind(data, fdes)
            self.assertEqual(result['constructor']['slot']['slot_calls'], 35)
            self.assertEqual(len(result['flag_25c']['set_to_1_after_constructor']), 5)
            self.assertEqual(result['observer_window']['deadline']['on_failure']['tuple'],
                             [2147473118, 86399, 999999999])
            self.assertIn(b'"sha256"', packet.render(result))

    def test_malformed_data_and_fdes_refused(self):
        data, secs, fdes = self._genuine()
        with self._patched(secs):
            for bad in (bytearray(data), 'x', None):
                with self.assertRaises(ValueError):
                    packet.bind(bad, fdes)
            for bad_fdes in (tuple(fdes), [dict(fdes[0], start=float(fdes[0]['start']))] + fdes[1:],
                             [{k: v for k, v in fdes[0].items() if k != 'end'}] + fdes[1:]):
                with self.assertRaises(ValueError):
                    packet.bind(data, bad_fdes)
            with self.assertRaises(ValueError):
                packet.frame(fdes, packet.OBSERVER + 0.5)
            with self.assertRaises(ValueError):
                packet.frame(tuple(fdes), packet.OBSERVER)

    def test_malformed_sections_refused(self):
        data, secs, fdes = self._genuine()
        missing = [dict(s) for s in secs]; del missing[0]['size']
        with self._patched(missing):
            with self.assertRaises(ValueError):
                packet.bind(data, fdes)
        dup = secs + [dict(secs[1], address=0x7000000, offset=0, size=16)]
        with self._patched(dup):
            with self.assertRaises(ValueError):
                packet.bind(data, fdes)
        with self._patched([s for s in secs if s['name'] != '.text']):
            with self.assertRaises(ValueError):
                packet.text(data)
        beyond = [dict(s, size=24 * 400) if s['type'] == 4 else s for s in secs]
        with self._patched(beyond):
            with self.assertRaises(ValueError):
                packet.relocations(data)

    def test_malformed_reads_refused(self):
        data, secs, fdes = self._genuine()
        with self._patched(secs):
            with self.assertRaises(ValueError):
                packet.read_va(data, 0x4679d0 + 0.5, 4)
            with self.assertRaises(ValueError):
                packet.read_va(data, 0x4679d0, -4)
            with self.assertRaises(ValueError):
                packet.fixed(data, next(iter(packet.OBSERVER_FIXED)), b'\x00')
            with self.assertRaises(ValueError):
                packet.rip_target(data, packet.REFERENCES[0][0], packet.REFERENCES[0][1], 3)
            with self.assertRaises(ValueError):
                packet.census(data, 'x', packet.CTOR_SLOT)
            with self.assertRaises(ValueError):
                packet.census(data, float(packet.CTOR), packet.CTOR_SLOT)
            with self.assertRaises(ValueError):
                packet.byte_stores(data, 0x25c + 0.5)
            with self.assertRaises(ValueError):
                packet.byte_stores(data, -1)
        short = [dict(s, size=0x5000000) if s['name'] == '.rodata' else s for s in secs]
        with self._patched(short):
            with self.assertRaises(ValueError):
                packet.read_va(data, 0x4A80070, 16)

    def test_render_and_entrypoints_refused(self):
        from unittest.mock import patch
        for bad in ([1], {'a': float('nan')}, {'a': float('inf')}, {'a': (1, 2)}, {1: 'x'}, {'a': b'x'}):
            with self.assertRaises(ValueError):
                packet.render(bad)
        with self.assertRaises(ValueError):
            packet.generate(binary='x')
        with patch.object(packet, 'manifest_item', lambda root, rel: {}):
            with self.assertRaises(ValueError):
                packet.generate(binary=Path('/tmp/nope'))
        with self.assertRaises(ValueError):
            packet.main([1])
        with self.assertRaises(ValueError):
            packet.main('--check')


if __name__ == '__main__':
    unittest.main()
