"""Node #115 last applied height from replica_cmds. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import replica_cmds_last_height_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-replica-cmds-last-height-115/evidence.json'


class ReplicaCmdsLastHeightTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_entry_and_census(self):
        census = self.result['census']
        self.assertEqual(census['slot_0x64e7720_calls'], ['0x2b41d3c'])
        self.assertEqual(census['mapper_direct_calls'], ['0x543db64'])
        self.assertEqual(census['next_back_direct_calls'], ['0x543db40', '0x595b726'])
        self.assertEqual(self.result['locations'], {
            '0x64b6838': 'node/src/startup.rs:364:19',
            '0x64b6850': 'node/src/startup.rs:376:21',
            '0x64b6868': 'node/src/startup.rs:384:19'})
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

    def test_take_limit_rejected(self):
        # take(5) -> take(6)
        self._rejects(self._patch(0x595b2b9 + 8, b'\x06'))

    def test_maximum_rejected(self):
        # cmovbe r14, r9 -> cmovae r14, r9 (minimum)
        self._rejects(self._patch(0x595b3a7 + 2, b'\x43'))

    def test_back_handle_rejected(self):
        # cmp dword [rsi+0x20], 1 -> [rsi+0x00] (front handle)
        self._rejects(self._patch(0x5152d1e + 2, b'\x00'))

    def test_decimal_base_rejected(self):
        # mov edi, 10 -> mov edi, 16
        self._rejects(self._patch(0x595bb29 + 1, b'\x10'))

    def test_saturation_rejected(self):
        # cmovae r15, r12 -> cmovb r15, r12
        self._rejects(self._patch(0x595bbb3 + 2, b'\x42'))

    def test_lz4_suffix_rejected(self):
        # '.lz4' -> '.lz5'
        self._rejects(self._patch(0x1500e71 + 7, b'\x35'))

    def test_replica_cmds_name_rejected(self):
        self._rejects(self._patch(0x9383d2, b'R'))

    def test_error_text_rejected(self):
        # "no end heights found" -> "no end heights fonnd"
        self._rejects(self._patch(0x439f32 + 18, b'n'))



class ExactTypeControls(unittest.TestCase):
    def test_glob_census_location_bind_render_exact(self):
        import struct
        from unittest import mock
        class Va(int):
            pass
        class Targets(list):
            pass
        class Fdes(list):
            pass
        class ResultDict(dict):
            pass
        code = b'\xe8' + struct.pack('<i', 0x200 - 5) + b'\xff\x15' + struct.pack('<i', 0x300 - 11) + b'\x90' * 10
        data = code + b'\x00' * 50
        secs = [{'name': '.dynsym', 'type': 0, 'offset': 0}, {'name': '.dynstr', 'type': 0, 'offset': 0}]
        with mock.patch.object(packet, 'sections', lambda data: secs):
            self.assertIsNone(packet.glob_dat_symbol(data, 0x1000))
        with mock.patch.object(packet, 'text', lambda data: (0, data)):
            self.assertEqual(packet.call_census(data, [0x200], [0x300]), ({0x200: [0]}, {0x300: [5]}))
            self.assertEqual(packet.call_census(data, (0x200,), (0x300,)), ({0x200: [0]}, {0x300: [5]}))
            for fn, args in ((packet.call_census, (bytearray(data), [0x200], [0x300])),
                             (packet.call_census, (data, Targets([0x200]), [0x300])),
                             (packet.call_census, (data, [True], [0x300])),
                             (packet.call_census, (data, [0x200], [Va(0x300)])),
                             (packet.call_census, (data, [512.0], [0x300]))):
                with self.assertRaisesRegex(ValueError, 'exact'):
                    fn(*args)
        for fn, args in ((packet.glob_dat_symbol, (bytearray(data), 0x1000)),
                         (packet.glob_dat_symbol, (data, True)),
                         (packet.location, (bytearray(data), 0x1000)),
                         (packet.location, (data, 4096.0)),
                         (packet.bind, (bytearray(data), [])),
                         (packet.bind, (data, Fdes())),
                         (packet.bind, (data, ()))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaisesRegex(ValueError, 'exact'):
            packet.render(ResultDict(a=1))


class ReplicaCmdsLastHeightRenderExactTest(unittest.TestCase):
    def test_render_requires_exact_nested_evidence(self):
        # Only the top-level dict was exact-checked: fabricated
        # nested values rendered as if they were bind evidence.
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        shared = {'x': 1}
        self.assertEqual(
            packet.render({'a': shared, 'b': shared}),
            b'{\n  "a": {\n    "x": 1\n  },\n  "b": {\n    "x": 1\n  }\n}\n')
        for bad in ({'a': 1.5}, {'a': (1,)}, {1: 'a'},
                    {'a': b'x'}, {'a': float('nan')}):
            with self.assertRaises(ValueError):
                packet.render(bad)
        cyclic = {}
        cyclic['self'] = cyclic
        with self.assertRaises(ValueError):
            packet.render(cyclic)
        loop = []
        loop.append(loop)
        with self.assertRaises(ValueError):
            packet.render({'a': loop})



class QwordBoundControls(unittest.TestCase):
    def test_slot_va_targets_slots_must_be_qwords(self):
        # Exact-int checks alone accepted negative / wider-than-qword
        # addresses: glob_dat_symbol silently returned None and
        # call_census returned empty census entries for addresses no
        # ELF64 qword slot/target can hold.
        from unittest import mock
        data = b'\x90' * 16
        secs = [{'name': '.dynsym', 'type': 0, 'offset': 0},
                {'name': '.dynstr', 'type': 0, 'offset': 0}]
        with mock.patch.object(packet, 'sections', lambda data: secs):
            self.assertIsNone(packet.glob_dat_symbol(data, 0xFFFFFFFFFFFFFFFF))
            for bad in (-1, 0x10000000000000000):
                with self.assertRaisesRegex(ValueError, 'exact qword'):
                    packet.glob_dat_symbol(data, bad)
        with mock.patch.object(packet, 'text', lambda data: (0, data)):
            self.assertEqual(
                packet.call_census(data, [0], [0xFFFFFFFFFFFFFFFF]),
                ({0: []}, {0xFFFFFFFFFFFFFFFF: []}))
            for targets, slots in (([-1], []), ([0x10000000000000000], []),
                                   ([], [-1]), ([], [0x10000000000000000])):
                with self.assertRaisesRegex(ValueError, 'exact qword'):
                    packet.call_census(data, targets, slots)
        for bad in (-1, 0x10000000000000000):
            with self.assertRaisesRegex(ValueError, 'exact qword'):
                packet.location(data, bad)

if __name__ == '__main__':
    unittest.main()
