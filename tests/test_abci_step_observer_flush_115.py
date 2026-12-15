"""Node #115 liner flush interval and flush gate. Mutations stay in a copied image."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
import abci_step_observer_flush_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-abci-step-observer-flush-115/evidence.json'


class AbciStepObserverFlushTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_interval_source(self):
        init = self.result['initializer']
        self.assertEqual(init['env_name'], 'LINER_FLUSH_PERIOD')
        self.assertIn('-> 60.0', init['lookup'])
        self.assertIn('liner.rs:17:74', init['parse'])
        self.assertIn('liner.rs:17:84', init['check'])
        cell = self.result['interval_global']
        self.assertEqual(cell['relocations_into_cell'], ['0x64e0030'])
        self.assertEqual(cell['rip_relative_refs_to_cell'], 0)
        self.assertEqual(cell['slot_loads'], ['0x14c3b6f'])
        self.assertEqual(cell['open_slot_calls'], 104)
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

    def test_check_predicate(self):
        self.assertEqual(self.result['initializer']['check_samples'],
                         {'0.0': True, '-0.0': True, '5e-324': True, '60.0': True, '1e300': True,
                          '-1.0': False, '-5e-324': False, 'inf': False, 'nan': False})

    def test_writer_states_start_none(self):
        states = self.result['observer_writer_states']
        self.assertEqual(states['object_0xb0_copies_into_plus_0x98'], ['0x1548da1'])
        self.assertEqual(states['constructor_slot_calls'], 35)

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

    def test_env_name_rejected(self):
        # LINER_FLUSH_PERIOD -> LINER_FLUSH_PERIOE
        self._rejects(self._patch(packet.ENV_NAME[0] + 17, b'E'))

    def test_default_rejected(self):
        # 60.0 -> 61.0
        self._rejects(self._patch(packet.DEFAULT, struct.pack('<d', 61.0)))

    def test_state_at_rest_rejected(self):
        # state dword 3 -> 0 (would read as complete)
        self._rejects(self._patch(packet.GLOBAL + 8, b'\x00'))

    def test_location_line_rejected(self):
        # liner.rs:17:74 -> 18:74
        self._rejects(self._patch(packet.LOC_PARSE + 16, b'\x12'))

    def test_check_sign_rejected(self):
        # setns al -> sets al
        self._rejects(self._patch(0x14c483d, b'\x0f\x98'))

    def test_gate_date_compare_rejected(self):
        # setl dl -> setg dl
        self._rejects(self._patch(0x154cf77, b'\x0f\x9f'))

    def test_gate_fraction_compare_rejected(self):
        # jb -> jbe (flush on equal time)
        self._rejects(self._patch(0x154cfb4, b'\x76'))

    def test_gate_divisor_rejected(self):
        # 0x112e0be826d694b3 -> 0x112e0be826d694b4
        self._rejects(self._patch(0x154cebe, b'\xb4'))

    def test_constructor_none_rejected(self):
        # movabs rax, 0x8000000000000000 -> 0
        self._rejects(self._patch(0x1548bdd + 9, b'\x00'))

    def test_observer_skip_rejected(self):
        # jo 0x1548657 -> jno
        self._rejects(self._patch(0x1548884, b'\x0f\x81'))

    def test_second_state_offset_rejected(self):
        # 0x1548db5 lea rdi, [r14+0x148] -> [r14+0x98]
        self._rejects(self._patch(0x1548db5 + 3, b'\x98\x00'))


class ExactRecordTests(unittest.TestCase):
    """Malformed evidence records must be refused cleanly, never credited or leaked."""

    def _genuine(self):
        def sec(name, typ, addr, off, size):
            return {'name': name, 'type': typ, 'flags': 6, 'address': addr, 'offset': off, 'size': size}
        secs = [sec('.rodata', 1, 0x400000, 0, 0x80000), sec('.text', 1, 0x14c0000, 0x80000, 0x240000),
                sec('.data', 1, 0x63f0000, 0x2c0000, 0x110000), sec('.rela.dyn', 4, 0x6600000, 0x3d0000, 384),
                sec('.dynsym', 11, 0x300000, 0x3d1000, 48), sec('.dynstr', 3, 0x301000, 0x3d2000, 64)]
        data = bytearray(0x3d2000 + 64)
        def put(va, b):
            for s in secs:
                if s['address'] <= va < s['address'] + s['size'] and s['name'] in ('.rodata', '.text', '.data'):
                    o = s['offset'] + va - s['address']; data[o:o + len(b)] = b; return
            raise AssertionError(hex(va))
        for va, h in packet.FIXED.items():
            put(va, bytes.fromhex(h))
        for va, prefix, length, target in packet.REFERENCES:
            put(va, prefix + struct.pack('<i', target - (va + length)))
        put(packet.ENV_NAME[0], packet.ENV_NAME[1])
        put(packet.RESULT_UNWRAP[0], packet.RESULT_UNWRAP[1])
        put(packet.OPTION_UNWRAP[0], packet.OPTION_UNWRAP[1])
        put(packet.DEFAULT, struct.pack('<d', 60.0))
        put(packet.FALLBACK, struct.pack('<III', 0x1234, 86399, 999999999))
        put(packet.GLOBAL, struct.pack('<QII', 0, 3, 0))
        put(0x470000, b'base/src/liner.rs')
        put(packet.LOC_PARSE, b'\x00' * 8 + struct.pack('<QII', 17, 17, 74))
        put(packet.LOC_CHECK, b'\x00' * 8 + struct.pack('<QII', 17, 17, 84))
        put(0x154891f, b'\xff\x15' + struct.pack('<i', packet.OPEN_SLOT - (0x154891f + 6)))
        put(0x1547cc7, b'\xff\x15' + struct.pack('<i', packet.OPEN_SLOT - (0x1547cc7 + 6)))
        put(0x14c383f, b'\xff\x15' + struct.pack('<i', packet.GATE_SLOT - (0x14c383f + 6)))
        put(0x1549000, b'\xff\x15' + struct.pack('<i', 0x64e1020 - (0x1549000 + 6)))
        rows = [(va, 8, tgt) for va, tgt in packet.SLOTS.items()] + [(packet.MEMCPY_SLOT, (1 << 32) | 6, 0),
                (packet.LOC_PARSE, 8, 0x470000), (packet.LOC_CHECK, 8, 0x470000)]
        for i, (va, info, add) in enumerate(rows):
            data[0x3d0000 + 24 * i:0x3d0000 + 24 * i + 24] = struct.pack('<QQq', va, info, add)
        data[0x3d1000 + 24:0x3d1000 + 28] = struct.pack('<I', 1)
        data[0x3d2000:0x3d2000 + 8] = b'\x00memcpy\x00'
        spans = (packet.OBSERVER, packet.CONSTRUCTOR, packet.OPEN, packet.INIT, packet.ONCE_CLOSURE,
                 packet.GATE, packet.SECONDS, packet.OPTION_PANIC, packet.PARSE_F64, packet.ENV_LOOKUP,
                 packet.TIME_ADD, packet.DATE_ADD)
        fdes = [{'start': a, 'end': b} for a, b in spans]
        return bytes(data), secs, fdes

    def _patched(self, secs):
        from unittest.mock import patch
        return patch.object(packet, 'sections', lambda data: secs)

    def test_genuine_records_still_pass(self):
        data, secs, fdes = self._genuine()
        with self._patched(secs):
            result = packet.bind(data, fdes)
            self.assertEqual(result['initializer']['env_name'], 'LINER_FLUSH_PERIOD')
            self.assertEqual(result['interval_global']['slot_loads'], ['0x14c3b6f'])
            self.assertEqual(result['observer_writer_states']['object_0xb0_copies_into_plus_0x98'], ['0x1548da1'])
            self.assertTrue(packet.accepted(60.0))
            self.assertIn(b'"sha256"', packet.render(result))

    def test_malformed_data_and_fdes_refused(self):
        data, secs, fdes = self._genuine()
        with self._patched(secs):
            for bad in (bytearray(data), 'x', None):
                with self.assertRaises(ValueError):
                    packet.bind(bad, fdes)
            for bad_fdes in (tuple(fdes), [dict(fdes[0], start=float(fdes[0]['start']))] + fdes[1:],
                             [{k: v for k, v in fdes[0].items() if k != 'end'}] + fdes[1:], fdes + [dict(fdes[-1])]):
                with self.assertRaises(ValueError):
                    packet.bind(data, bad_fdes)
            with self.assertRaises(ValueError):
                packet.accepted(60)
            with self.assertRaises(ValueError):
                packet.accepted('60.0')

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
        with self._patched([s for s in secs if s['name'] != '.dynsym']):
            with self.assertRaises(ValueError):
                packet.dynamic_symbol_name(data, 1)
        beyond = [dict(s, size=24 * 400) if s['type'] == 4 else s for s in secs]
        with self._patched(beyond):
            with self.assertRaises(ValueError):
                packet.relocations(data)

    def test_malformed_reads_refused(self):
        data, secs, fdes = self._genuine()
        with self._patched(secs):
            with self.assertRaises(ValueError):
                packet.read_va(data, 0x464990 + 0.5, 4)
            with self.assertRaises(ValueError):
                packet.read_va(data, 0x464990, -4)
            with self.assertRaises(ValueError):
                packet.fixed(data, next(iter(packet.FIXED)), b'\x00')
            with self.assertRaises(ValueError):
                packet.rip_target(data, packet.REFERENCES[0][0], packet.REFERENCES[0][1], 3)
            with self.assertRaises(ValueError):
                packet.rip_target(data, packet.REFERENCES[0][0], bytearray(packet.REFERENCES[0][1]), packet.REFERENCES[0][2])
            with self.assertRaises(ValueError):
                packet.dynamic_symbol_name(data, -1)
            with self.assertRaises(ValueError):
                packet.dynamic_symbol_name(data, 1.0)
            with self.assertRaises(ValueError):
                packet.slot_calls(data, 'x')
            with self.assertRaises(ValueError):
                packet.rip_refs(data, 'x', packet.GLOBAL + 16)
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
