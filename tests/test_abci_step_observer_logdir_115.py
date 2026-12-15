"""Node #115 line writer constructors and where writers are stored. Mutations stay in a copied image."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import abci_step_observer_logdir_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-abci-step-observer-logdir-115/evidence.json'


class AbciStepObserverLogdirTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_census(self):
        w = self.result['writer_constructors']
        self.assertEqual((w['daily']['calls'], w['hourly']['calls']), (32, 27))
        self.assertEqual(w['functions_calling_either'], 22)
        self.assertEqual(self.result['observer_constructor']['calls'], 35)
        self.assertEqual(self.result['functions_calling_both'],
                         ['0x2af45f0', '0x2cc1120', '0x51c9cb0', '0x5a6bfb0'])
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertFalse(self.result['gates_changed'])

    def test_only_constructor_fills_state_offsets(self):
        census = self.result['writer_copy_census']
        self.assertEqual(census['non_stack_state_offset_mod_0x260'],
                         [['0x1548dad', '0x98'], ['0x1548dc4', '0x148']])
        self.assertEqual(census['mov_edx_0xb0'], 1189)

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

    def test_hourly_byte_rejected(self):
        # mov byte [rbx+0xa8], 1 -> 0
        self._rejects(self._patch(0x1546046 + 6, b'\x00'))

    def test_slash_check_rejected(self):
        # cmp byte [r14], '/' -> '.'
        self._rejects(self._patch(0x1546747 + 3, b'\x2e'))

    def test_data_template_rejected(self):
        # {}/data/{} -> {}/dbta/{}
        self._rejects(self._patch(0x448b77 + 4, b'b'))

    def test_writer_name_rejected(self):
        # daily_liner -> daily_lineR
        self._rejects(self._patch(packet.DAILY_NAME[0] + 10, b'R'))

    def test_root_relocation_rejected(self):
        # root slot no longer resolves to the root cell: retarget the load
        self._rejects(self._patch(0x1546758 + 3, struct.pack('<i', 0)))

    def test_writer_placement_rejected(self):
        # lea rdi, [r12+0x720] -> [r12+0x7b8] (0x720 + 0x98)
        self._rejects(self._patch(0x51c9e9a + 4, b'\xb8\x07'))

    def test_observer_copy_length_rejected(self):
        # mov edx, 0x260 -> 0xb0 for the third observer copy
        self._rejects(self._patch(0x51c9e86 + 1, b'\xb0\x00'))

    def test_root_cell_initializer_rejected(self):
        # break the {}/code template the root initializer formats
        self._rejects(self._patch(0x43de2f + 3, b'C'))


class ExactRecordTests(unittest.TestCase):
    """Malformed evidence records must be refused cleanly, never credited or leaked."""

    def _genuine(self):
        def sec(name, typ, addr, off, size):
            return {'name': name, 'type': typ, 'flags': 6, 'address': addr, 'offset': off, 'size': size}
        secs = [sec('.rodata', 1, 0x400000, 0, 0x80000), sec('.text', 1, 0x51c0000, 0x80000, 0x900000),
                sec('.aux', 1, 0x1546000, 0x980000, 0x233000), sec('.rela.dyn', 4, 0x64e0000, 0xBB3000, 120)]
        data = bytearray(0xBB3000 + 120)
        def put(va, b):
            for s in secs:
                if s['address'] <= va < s['address'] + s['size']:
                    o = s['offset'] + va - s['address']; data[o:o + len(b)] = b; return
            raise AssertionError(hex(va))
        for va, h in packet.FIXED.items():
            put(va, bytes.fromhex(h))
        for va, prefix, length, target in packet.REFERENCES:
            put(va, prefix + struct.pack('<i', target - (va + length)))
        put(packet.DAILY_NAME[0], packet.DAILY_NAME[1])
        put(0x448b77, b'\xc0\x06/data/\xc0\x00'); put(0x43de2f, b'\xc0\x05/code')
        slots = {packet.DAILY_SLOT: packet.DAILY, packet.HOURLY_SLOT: packet.HOURLY, packet.CTOR_SLOT: packet.CTOR,
                 packet.ROOT_SLOT: packet.ROOT_CELL, packet.ROOT_CELL: packet.ROOT_INIT}
        for i, (va, tgt) in enumerate(slots.items()):
            data[0xBB3000 + 24 * i:0xBB3000 + 24 * i + 24] = struct.pack('<QQq', va, 8, tgt)
        fdes = [{'start': 0x51c9cb0, 'end': 0x51ca100}, {'start': 0x5a6bfb0, 'end': 0x5a6d100},
                {'start': 0x1546000, 'end': 0x1547000}]
        return bytes(data), secs, fdes

    def _patched(self, secs):
        from unittest.mock import patch
        return patch.object(packet, 'sections', lambda data: secs)

    def test_genuine_records_still_pass(self):
        data, secs, fdes = self._genuine()
        with self._patched(secs):
            result = packet.bind(data, fdes)
            self.assertEqual(result['functions_calling_both'], ['0x51c9cb0', '0x5a6bfb0'])
            self.assertIn(b'"sha256"', packet.render(result))
            self.assertEqual(packet.lea_rdi(bytes.fromhex('498dbc2420070000'), 0), (0x720, False))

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
                packet.relative_relocations(data)

    def test_malformed_reads_refused(self):
        data, secs, fdes = self._genuine()
        with self._patched(secs):
            with self.assertRaises(ValueError):
                packet.read_va(data, 0x448b77 + 0.5, 4)
            with self.assertRaises(ValueError):
                packet.read_va(data, 0x448b77, -4)
            with self.assertRaises(ValueError):
                packet.fixed(data, next(iter(packet.FIXED)), b'\x00')
            with self.assertRaises(ValueError):
                packet.rip_target(data, packet.REFERENCES[0][0], packet.REFERENCES[0][1], 3)
            with self.assertRaises(ValueError):
                packet.rip_target(data, packet.REFERENCES[0][0], bytearray(packet.REFERENCES[0][1]), packet.REFERENCES[0][2])
            with self.assertRaises(ValueError):
                packet.slot_calls(data, 'x')
            with self.assertRaises(ValueError):
                packet.lea_rdi(b'\x48\x8d\x7c\x24\x10', 99)
            with self.assertRaises(ValueError):
                packet.lea_rdi([0x48, 0x8d, 0x7c, 0x24, 0x10], 0)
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
