"""Node #115 l1 hash map at engine value +0x3e0. Mutations stay in a copied image."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import l1_hash_map_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-l1-hash-map-115/evidence.json'


class L1HashMapTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_trim_shapes_match(self):
        maps = self.result['maps']
        for key in ('l1', 'digest'):
            self.assertEqual(maps[key]['trim_threshold'], 0x33)
            self.assertEqual(maps[key]['step_back_calls'], 50)
            self.assertEqual((maps[key]['insert_calls'], maps[key]['split_calls']), (1, 1))
        self.assertEqual(maps['l1']['callers'], ['0x5a08267', '0x5a08ac7'])
        self.assertEqual(self.result['l1_split_sites'], ['0x5a04d9a', '0x5a0584e', '0x5a0707c'])
        self.assertEqual(self.result['step_visor_write']['location'], 'l1/src/abci/engine.rs:316:46')
        self.assertFalse(self.result['gates_changed'])

    def test_committed_packet_matches(self):
        self.assertEqual(packet.render(self.result), PACKET.read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(packet.main(['--out', tmp, '--check']), 0)

    def _patch(self, va, new):
        sec = next(s for s in sections(self.data) if s['type'] != 8 and s['address'] <= va < s['address'] + s['size'])
        off = sec['offset'] + va - sec['address']
        broken = bytearray(self.data)
        broken[off:off + len(new)] = new
        return bytes(broken)

    def _rejects(self, data):
        with self.assertRaises(ValueError):
            packet.bind(data, self.fdes)

    def test_trim_threshold_rejected(self):
        # cmp rdx, 0x33 -> 0x34
        self._rejects(self._patch(0x5a04711 + 3, b'\x34'))

    def test_insert_call_rejected(self):
        # call 0x4dce8b0 -> other target
        self._rejects(self._patch(0x5a04708 + 1, b'\xa4'))

    def test_step_map_offset_rejected(self):
        # lea rdi, [r14+0x3e0] -> [r14+0x3e8]
        self._rejects(self._patch(0x5a08255 + 3, b'\xe8'))

    def test_wrapper_saturation_rejected(self):
        # inc rax -> dec rax
        self._rejects(self._patch(0x5a0581d + 2, b'\xc8'))

    def test_wrapper_split_rejected(self):
        # call 0x4de4a60 -> other target
        self._rejects(self._patch(0x5a0584e + 1, b'\x0e'))

    def test_visor_name_rejected(self):
        # visor_abci_state -> Visor_abci_state
        self._rejects(self._patch(0x4564d0, b'V'))

    def test_location_line_rejected(self):
        # engine.rs:316 -> 317
        self._rejects(self._patch(0x64b7f80 + 16, b'\x3d'))

    def test_freeze_field_rejected(self):
        # movups [rax+0x10e8] -> [rax+0x10f0]
        self._rejects(self._patch(0x5a081f4 + 3, b'\xf0'))



class ExactTypeControls(unittest.TestCase):
    def test_exact_operand_types(self):
        from unittest import mock
        class ResultDict(dict): pass
        class FdesList(list): pass
        data = bytes(64)
        name = b'visor_abci_state'
        path = b'l1/src/abci/engine.rs'
        def fake_read(d, va, n):
            if va == packet.NAME_SLICE + 8: return struct.pack('<Q', len(name))
            if va == 0x1000: return name
            if va == packet.LOCATION + 8:
                return struct.pack('<QII', len(path), 316, 46)
            if va == 0x2000: return path
            return b'\x33'
        rel = {0x64e0990: 0x1629690, packet.NAME_SLICE: 0x1000,
               packet.LOCATION: 0x2000}
        calls = {0x4de4a60: [0x5a04d9a, 0x5a0584e, 0x5a0707c]}
        frames = {0x5a04d9a: packet.L1_INSERT,
                  0x5a0584e: packet.WRAPPER_A, 0x5a0707c: packet.WRAPPER_B,
                  0x5a08267: packet.STEP_A, 0x5a08ac7: packet.STEP_B,
                  packet.L1_INSERT: packet.L1_INSERT,
                  packet.DIGEST_INSERT: packet.DIGEST_INSERT}
        with mock.patch.object(packet, 'fixed', lambda *a: None), \
             mock.patch.object(packet, 'relative_relocations', lambda d: rel), \
             mock.patch.object(packet, 'read_va', fake_read), \
             mock.patch.object(packet, 'direct_calls',
                               lambda d, target: calls.get(target, [])), \
             mock.patch.object(packet, 'frame', lambda f, va: frames[va]):
            self.assertEqual(packet.location(data, packet.LOCATION),
                             (path.decode(), 316, 46))
            self.assertEqual(packet.count_in(data, [], 0x4de4a60, packet.WRAPPER_A), 1)
            self.assertEqual(packet.bind(data, [])['sha256'], packet.SHA256)
            for fn, args in ((packet.location, (bytearray(data), packet.LOCATION)),
                             (packet.location, (data, True)),
                             (packet.count_in, (bytearray(data), [], 1, 2)),
                             (packet.count_in, (data, FdesList(), 1, 2)),
                             (packet.count_in, (data, [], True, 2)),
                             (packet.count_in, (data, [], 1, True)),
                             (packet.bind, (bytearray(data), [])),
                             (packet.bind, (data, FdesList()))):
                with self.assertRaises(ValueError):
                    fn(*args)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaises(ValueError):
            packet.render(ResultDict(a=1))

    def test_address_operands_must_fit_qword(self):
        from unittest import mock
        for bad in (-1, 1 << 64):
            with self.assertRaises(ValueError):
                packet.count_in(bytes(64), [], bad, packet.WRAPPER_A)
            with self.assertRaises(ValueError):
                packet.count_in(bytes(64), [], 0x4de4a60, bad)
            with mock.patch.object(packet, 'relative_relocations', lambda d: {}):
                with self.assertRaises(ValueError):
                    packet.location(bytes(64), bad)


class L1HashMapRenderExactTest(unittest.TestCase):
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


class L1HashMapSurrogateRenderTest(unittest.TestCase):
    def test_render_refuses_surrogate_text(self):
        # Exact str keys/values were accepted without a UTF-8
        # check, so a lone surrogate rendered as the invalid
        # JSON escape for U+D800 instead of refusing.
        self.assertEqual(packet.render({'a': 'x'}), b'{\n  "a": "x"\n}\n')
        for bad in ({'a': '\ud800'}, {'\ud800': 1}, {'a': ['\udfff']}):
            with self.assertRaises(ValueError):
                packet.render(bad)


if __name__ == '__main__':
    unittest.main()
