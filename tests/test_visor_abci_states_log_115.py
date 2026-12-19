"""Node #115 'node save visor_abci_state' periodic task. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import visor_abci_states_log_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-visor-abci-states-log-115/evidence.json'


class VisorAbciStatesLogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_spawn_and_loop(self):
        spawn = self.result['spawn']
        self.assertEqual(spawn['vtable_lea_sites'], ['0x2aed339', '0x2cb8959'])
        self.assertEqual(spawn['name'], 'node save visor_abci_state')
        self.assertEqual(self.result['loop']['interval_seconds'], 5)
        self.assertEqual(self.result['loop']['direct_calls_to_loop'], 0)
        self.assertEqual(self.result['read_wrapper']['direct_calls'], 1)
        self.assertEqual(self.result['visor_state_fields'],
                         ['hardfork_version', 'initial_height', 'height',
                          'scheduled_freeze_height', 'consensus_time', 'wall_clock_time'])
        self.assertFalse(self.result['gates_changed'])

    def test_committed_packet_matches(self):
        self.assertEqual(packet.render(self.result), PACKET.read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(packet.main(['--out', tmp, '--check']), 0)

    def _offset(self, va):
        sec = next(s for s in sections(self.data)
                   if s['type'] != 8 and s['address'] <= va < s['address'] + s['size'])
        return sec['offset'] + va - sec['address']

    def _rejects(self, va, new):
        broken = bytearray(self.data)
        off = self._offset(va)
        broken[off:off + len(new)] = new
        with self.assertRaises(ValueError):
            packet.bind(bytes(broken), self.fdes)

    def test_interval_rejected(self):
        # mov r14d, 5 -> 6
        self._rejects(0x5a39720 + 2, b'\x06')

    def test_clock_rejected(self):
        # CLOCK_MONOTONIC (1) -> CLOCK_REALTIME (0)
        self._rejects(0x5a3975d + 1, b'\x00')

    def test_task_name_rejected(self):
        self._rejects(0x93b0b6 + 5, b'S')

    def test_vtable_call_rejected(self):
        # relocation addend of the vtable call slot
        rel = next(s for s in sections(self.data) if s['type'] == 4 and s['name'] == '.rela.dyn')
        import struct
        blob = self.data[rel['offset']:rel['offset'] + rel['size']]
        for i in range(0, len(blob), 24):
            va, info, add = struct.unpack_from('<QQq', blob, i)
            if va == 0x64b8b30:
                broken = bytearray(self.data)
                struct.pack_into('<q', broken, rel['offset'] + i + 16, add + 1)
                with self.assertRaises(ValueError):
                    packet.bind(bytes(broken), self.fdes)
                return
        self.fail('vtable relocation not found')

    def test_field_name_rejected(self):
        # scheduled_freeze_height -> Scheduled_freeze_height
        self._rejects(0x91f983, b'S')

    def test_counter_block_rejected(self):
        # lea rbx, [r13+0xb50] -> [r13+0xb58]
        self._rejects(0x564844c + 3, b'\x58')

    def test_read_name_rejected(self):
        # get_visor_state -> gEt_visor_state
        self._rejects(0x93b0e1 + 1, b'E')

    def test_eintr_retry_rejected(self):
        # cmp eax, 4 -> cmp eax, 5
        self._rejects(0x5a39774 + 2, b'\x05')



class ExactTypeControls(unittest.TestCase):
    def test_symbol_field_census_location_render_exact(self):
        import struct
        from unittest import mock
        class ResultDict(dict):
            pass
        img = bytearray(400)
        img[200:207] = b'\x00clock\x00'
        struct.pack_into('<QQq', img, 0, 0x300, (1 << 32) | 6, 0)
        struct.pack_into('<I', img, 124, 1)
        data = bytes(img)
        secs = [{'name': '.dynsym', 'type': 11, 'offset': 100, 'address': 0, 'size': 48},
                {'name': '.dynstr', 'type': 3, 'offset': 200, 'address': 0, 'size': 16},
                {'name': '.rela.dyn', 'type': 4, 'offset': 0, 'address': 0, 'size': 24}]
        table = b'\x48\x8d\x35' + struct.pack('<i', 0x100 - 7) + b'\xba\x05\x00\x00\x00' + b'\x00' * 100
        code = b'\xe8' + struct.pack('<i', 0x100 - 5) + b'\x48\x8d\x35' + struct.pack('<i', 0x200 - 12)
        loc_reads = {(16 + 8, 16): struct.pack('<QII', 5, 10, 3), (0, 5): b'a.txt'}
        with mock.patch('elf_index.sections', lambda data: secs), \
                mock.patch.object(packet, 'read_va', lambda data, va, size: table[:size] if va == 0 and size > 16 else loc_reads[(va, size)]), \
                mock.patch.object(packet, 'text', lambda data: (0, code)):
            self.assertEqual(packet.glob_dat_symbol(data, 0x300), 'clock')
            self.assertEqual(packet.field_table(data, 0), [(0x100, 5)])
            self.assertEqual(packet.census(data, (0x100,), (0x200,)), {0x100: [0], 0x200: [5]})
            self.assertEqual(packet.location(data, 16, {16: 0}), (b'a.txt', 10, 3))
            for fn, args in ((packet.glob_dat_symbol, (bytearray(data), 0x300)),
                             (packet.glob_dat_symbol, (data, float(0x300))),
                             (packet.field_table, (bytearray(data), 0)),
                             (packet.field_table, (data, 0.0)),
                             (packet.field_table, (data, 0, float(0x1b0))),
                             (packet.census, (bytearray(data), (0x100,), (0x200,))),
                             (packet.census, (data, [0x100], (0x200,))),
                             (packet.census, (data, (float(0x100),), (0x200,))),
                             (packet.census, (data, (0x100,), [0x200])),
                             (packet.census, (data, (0x100,), (float(0x200),))),
                             (packet.location, (bytearray(data), 16, {16: 0})),
                             (packet.location, (data, 16.0, {16: 0})),
                             (packet.location, (data, 16, ResultDict({16: 0})))):
                with self.assertRaises(ValueError):
                    fn(*args)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaises(ValueError):
            packet.render(ResultDict(a=1))

if __name__ == '__main__':
    unittest.main()
