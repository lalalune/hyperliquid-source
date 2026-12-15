"""Node #115 block-step timer specialization and its five call sites. Mutations stay in a copied image."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
import abci_step_timer_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-abci-step-timer-115/evidence.json'


class AbciStepTimer115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_five_sites_pass_tags_zero_to_four(self):
        self.assertEqual([row['tag'] for row in self.result['sites']], [0, 1, 2, 3, 4])
        self.assertEqual([row['site_va'] for row in self.result['sites']],
                         ['0x5486544', '0x5a067ec', '0x5a06b29', '0x5a06e11', '0x5a0784c'])
        self.assertFalse(self.result['census']['tag_5_passed'])
        self.assertEqual(self.result['census']['host_direct_calls'], 1)
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

    def test_recorder_clock_conversion_and_sink(self):
        rec = self.result['recorder']
        self.assertEqual(rec['fde'], {'start_va': '0x5b2a130', 'end_va': '0x5b2aa61'})
        self.assertEqual(rec['clock']['import'], 'clock_gettime')
        self.assertEqual(rec['clock']['edi'], 1)
        self.assertEqual(rec['difference']['nanos_divisor'], 1e9)
        self.assertEqual(rec['sink_call']['target_va'], '0x1547530')
        self.assertEqual((rec['location']['path'], rec['location']['line'], rec['location']['column']),
                         ('node/src/group_and_seq_sampler.rs', 169, 10))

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

    def test_site_tag_immediate_rejected(self):
        # DeliverSignedActions site: mov esi, 2 -> mov esi, 5.
        self._rejects(self._patch(0x5a06b24 + 1, b'\x05'))

    def test_second_clock_id_rejected(self):
        self._rejects(self._patch(0x5b2a1ec + 1, b'\x00'))

    def test_nanos_divisor_operand_rejected(self):
        self._rejects(self._patch(0x5b2a1cc + 4, b'\x7d'))

    def test_checkpoint_reset_store_rejected(self):
        self._rejects(self._patch(0x5b2a1f6, b'\x49\x89\x07'))

    def test_location_line_rejected(self):
        self._rejects(self._patch(packet.LOCATION + 16, struct.pack('<I', 170)))

    def test_host_tag_load_rejected(self):
        self._rejects(self._patch(0x4da7e67 + 2, b'\x07'))

    def test_block_guard_rejected(self):
        # EndBlock site guard: cmp [rdi+0x12a0] -> cmp [rdi+0x12a8].
        self._rejects(self._patch(0x5a06df4 + 3, b'\xa8'))

    def test_extra_recorder_call_rejected(self):
        pad = packet.RECORDER_END
        _, run = packet.read_va(self.data, pad, 5)
        self.assertEqual(run, b'\xcc' * 5)
        self._rejects(self._patch(pad, b'\xe8' + struct.pack('<i', packet.RECORDER - (pad + 5))))


class ExactRecordTests(unittest.TestCase):
    """Malformed evidence records must be refused cleanly, never credited or leaked."""

    def _genuine(self):
        def sec(name, typ, addr, off, size):
            return {'name': name, 'type': typ, 'flags': 6, 'address': addr, 'offset': off, 'size': size}
        secs = [sec('.rodata', 1, 0x400000, 0, 0x80000), sec('.text', 1, 0x5480000, 0x80000, 0x800000),
                sec('.aux', 1, 0x4da7000, 0x880000, 0x1000), sec('.aux2', 1, 0x5c84000, 0x881000, 0x1000),
                sec('.data', 1, 0x64b0000, 0x882000, 0x20000), sec('.rela.dyn', 4, 0x64e0000, 0x8A2000, 72),
                sec('.dynsym', 11, 0x300000, 0x8A3000, 48), sec('.dynstr', 3, 0x301000, 0x8A4000, 64)]
        data = bytearray(0x8A4000 + 64)
        def put(va, b):
            for s in secs:
                if s['address'] <= va < s['address'] + s['size'] and s['name'] in ('.rodata', '.text', '.aux', '.aux2', '.data'):
                    o = s['offset'] + va - s['address']; data[o:o + len(b)] = b; return
            raise AssertionError(hex(va))
        for va, prefix, length, target in packet.REFERENCES:
            put(va, prefix + struct.pack('<i', target - (va + length)))
        for va, h in packet.FIXED.items():
            put(va, bytes.fromhex(h))
        for va, h in packet.SUB_ORDERED.items():
            put(va, bytes.fromhex(h))
        put(packet.HOST_TAG_LOAD[0], bytes.fromhex(packet.HOST_TAG_LOAD[1]))
        for row in packet.SITES:
            put(row['site'], b'\xe8' + struct.pack('<i', packet.RECORDER - (row['site'] + 5)))
            put(row['tag_insn'][0], bytes.fromhex(row['tag_insn'][1]))
            put(row['checkpoint_lea'][0], bytes.fromhex(row['checkpoint_lea'][1]))
            put(row['checkpoint_lea'][0] - 7, bytes.fromhex(packet.ADD_RDI))
            cmp_va, cmp_hex, const_va, const_hex = packet.GUARDS[row['site']]
            put(cmp_va, bytes.fromhex(cmp_hex))
            if const_va is not None:
                put(const_va, bytes.fromhex(const_hex))
        put(0x5a067bf, bytes.fromhex('48ffc0')); put(0x5a067c2, bytes.fromhex('4889842418010000'))
        for va in (0x5a06afc, 0x5a06dec, 0x5a07827):
            put(va, bytes.fromhex('488b842418010000'))
        for row in packet.CHECKPOINTS:
            put(row['call'] - 5, bytes.fromhex('bf01000000'))
            put(row['call'], b'\xe8' + struct.pack('<i', packet.NOW - (row['call'] + 5)))
            a, ah, b, bh = row['stores']; put(a, bytes.fromhex(ah)); put(b, bytes.fromhex(bh))
        put(packet.NOW + 0xd, b'\xff\x15' + struct.pack('<i', packet.CLOCK_SLOT - (packet.NOW + 0xd + 6)))
        put(packet.NANOS, struct.pack('<d', 1e9)); put(packet.INFINITY, struct.pack('<d', float('inf')))
        put(packet.LOCATION + 8, struct.pack('<QII', 33, 169, 10))
        put(packet.LOCATION_PATH, b'node/src/group_and_seq_sampler.rs')
        for i, (va, info, add) in enumerate([(packet.CLOCK_SLOT, (1 << 32) | 6, 0), (packet.SINK_SLOT, 8, packet.SINK),
                                             (packet.LOCATION, 8, packet.LOCATION_PATH)]):
            data[0x8A2000 + 24 * i:0x8A2000 + 24 * i + 24] = struct.pack('<QQq', va, info, add)
        data[0x8A3000 + 24:0x8A3000 + 28] = struct.pack('<I', 1)
        data[0x8A4000:0x8A4000 + 15] = b'\x00clock_gettime\x00'
        fdes = [{'start': packet.RECORDER, 'end': packet.RECORDER_END}, {'start': packet.NOW, 'end': packet.NOW_END},
                {'start': packet.SUB, 'end': packet.SUB_END}, {'start': 0x54864a0, 'end': 0x548660e},
                {'start': 0x5a06600, 'end': 0x5a07eb6}]
        return bytes(data), secs, fdes

    def _patched(self, secs):
        from unittest.mock import patch
        return patch.object(packet, 'sections', lambda data: secs)

    def test_genuine_records_still_pass(self):
        data, secs, fdes = self._genuine()
        with self._patched(secs):
            result = packet.bind(data, fdes)
            self.assertEqual([row['tag'] for row in result['sites']], [0, 1, 2, 3, 4])
            self.assertEqual(result['recorder']['clock']['import'], 'clock_gettime')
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
                packet.frame(fdes, packet.RECORDER + 0.5)
            with self.assertRaises(ValueError):
                packet.frame(tuple(fdes), packet.RECORDER)

    def test_malformed_sections_refused(self):
        data, secs, fdes = self._genuine()
        missing = [dict(s) for s in secs]; del missing[0]['size']
        with self._patched(missing):
            with self.assertRaises(ValueError):
                packet.bind(data, fdes)
        with self._patched([s for s in secs if s['name'] != '.text']):
            with self.assertRaises(ValueError):
                packet.direct_branches(data, packet.RECORDER)
        with self._patched([s for s in secs if s['name'] != '.dynsym']):
            with self.assertRaises(ValueError):
                packet.dynamic_symbol(data, 1)
        beyond = [dict(s, size=24 * 400) if s['type'] == 4 else s for s in secs]
        with self._patched(beyond):
            with self.assertRaises(ValueError):
                packet.relocations(data)

    def test_malformed_reads_refused(self):
        data, secs, fdes = self._genuine()
        with self._patched(secs):
            with self.assertRaises(ValueError):
                packet.read_va(data, 0x431e32 + 0.5, 4)
            with self.assertRaises(ValueError):
                packet.read_va(data, 0x431e32, -4)
            with self.assertRaises(ValueError):
                packet.fixed(data, next(iter(packet.FIXED)), b'\x00')
            with self.assertRaises(ValueError):
                packet.rip_target(data, packet.REFERENCES[0][0], packet.REFERENCES[0][1], 3)
            with self.assertRaises(ValueError):
                packet.dynamic_symbol(data, -1)
            with self.assertRaises(ValueError):
                packet.dynamic_symbol(data, 1.0)
            with self.assertRaises(ValueError):
                packet.direct_branches(data, 'x')
            with self.assertRaises(ValueError):
                packet.f64(data, packet.NANOS + 0.5)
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
