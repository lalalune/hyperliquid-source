"""Node #115 parent mode bytes and the 60 s line-count loop. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
import parent_mode_bytes_115 as packet  # noqa: E402

PACKET = ROOT / 'research/work-items/RE-008-parent-mode-bytes-115/evidence.json'


class ParentModeBytesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_mode_stores_and_pollers(self):
        parents = self.result['parents']
        self.assertEqual(parents['0x2ae41e0']['mode_byte_stores'], {'0x2ae4604': 2, '0x2ae5469': 1})
        self.assertEqual(parents['0x2cde430']['mode_byte_stores'], {'0x2cde6d0': 2, '0x2cdf567': 1})
        self.assertEqual(parents['0x2ae41e0']['stores_to_0x249'], 0)
        self.assertEqual(len(parents['0x2cde430']['other_0x248_stores']), 6)
        self.assertEqual(self.result['pollers']['0x2aeaef0']['direct_calls'], ['0x2ae4627', '0x2ae548c'])
        self.assertEqual(self.result['line_count_loop']['callers'], ['0x2c7bb81'])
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

    def test_mode_value_rejected(self):
        # tag-2 mode store 2 -> 0
        self._rejects(self._patch(0x2ae4604 + 6, b'\x00'))

    def test_new_0x249_store_rejected(self):
        # 16-byte store at +0x248 -> +0x249
        self._rejects(self._patch(0x2ae5249 + 3, b'\x49'))

    def test_poller_call_rejected(self):
        # call 0x2aeaef0 -> one byte further
        self._rejects(self._patch(0x2ae4627 + 1, b'\xc5'))

    def test_poller_copy_rejected(self):
        # movups [rbx+0x38] -> [rbx+0x40]
        self._rejects(self._patch(0x2aeaf69 + 3, b'\x40'))

    def test_sleep_seconds_rejected(self):
        # r15d = 60 -> 61
        self._rejects(self._patch(0x2c7d980 + 2, b'\x3d'))

    def test_clock_rejected(self):
        # CLOCK_MONOTONIC (1) -> CLOCK_REALTIME (0)
        self._rejects(self._patch(0x2c7d9b9 + 1, b'\x00'))

    def test_eintr_rejected(self):
        # cmp eax, 4 -> cmp eax, 5
        self._rejects(self._patch(0x2c7d9d1 + 2, b'\x05'))

    def test_zero_block_rejected(self):
        self._rejects(self._patch(packet.ZERO_BLOCK, b'\x01'))



class ExactTypeControls(unittest.TestCase):
    def test_exact_operand_types(self):
        import struct
        from unittest import mock
        class ResultDict(dict): pass
        class FdesList(list): pass
        path = b'x/library/std/src/sys/thread/unix.rs'
        def read_va(d, va, n):
            return {packet.ZERO_BLOCK: bytes(16),
                    packet.LOCATION + 8: struct.pack('<Q', len(path)),
                    packet.LOCATION + 16: struct.pack('<II', 581, 17),
                    0x1000: path}[va]
        census = {p: list(s) for p, s in packet.POLLERS.items()}
        census[packet.LOOP[0]] = [0x2c7d9fe]
        with mock.patch.object(packet, 'fixed', lambda *a: None), \
             mock.patch.object(packet, 'relative_relocations',
                               lambda d: {packet.LINE_SLOT: packet.LINE_FN, packet.LOCATION: 0x1000}), \
             mock.patch.object(packet, 'call_census', lambda d, t: census), \
             mock.patch.object(packet, 'writes_248',
                               lambda d, lo, hi: [(v, 0x248) for v in packet.MODE_STORES if lo <= v < hi]), \
             mock.patch.object(packet, 'read_va', read_va), \
             mock.patch.object(packet, 'dynsym_name', lambda d, s: 'clock_nanosleep'):
            self.assertEqual(packet.bind(bytes(64), [])['sha256'], packet.SHA256)
            for args in ((bytearray(64), []), (bytes(64), FdesList())):
                with self.assertRaises(ValueError):
                    packet.bind(*args)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaises(ValueError):
            packet.render(ResultDict(a=1))


class ExactCensusStoreRenderControls(unittest.TestCase):
    def test_exact_census_store_and_render_operands(self):
        for args in ((bytearray(), (1,)), (b'', [True]), (b'', [1.0]),
                     (b'', [1, 1]), (b'', 'x')):
            with self.assertRaisesRegex(ValueError, 'call census requires'):
                packet.call_census(*args)
        for args in ((bytearray(), 0, 1), (b'', True, 2), (b'', 0, 1.0),
                     (b'', 2, 2), (b'', 3, 2)):
            with self.assertRaisesRegex(ValueError, 'store scan requires'):
                packet.writes_248(*args)
        for args in ((bytearray(), 1), (b'', True), (b'', 1.0)):
            with self.assertRaisesRegex(ValueError, 'dynsym name requires'):
                packet.dynsym_name(*args)
        for bad in ({'a': (1,)}, {1: 'a'}, {'a': float('nan')}, {'a': {1, 2}}):
            with self.assertRaisesRegex(ValueError, 'render requires'):
                packet.render(bad)


class ParentModeBytesRenderCycleTest(unittest.TestCase):
    def test_cyclic_evidence_refuses_shared_renders(self):
        # The recursive render check had no cycle guard: a cyclic
        # exact dict/list recursed until RecursionError instead of
        # refusing with ValueError. A shared acyclic sub-record
        # still renders in each place it appears.
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        shared = {'x': 1}
        self.assertEqual(
            packet.render({'a': shared, 'b': shared}),
            b'{\n  "a": {\n    "x": 1\n  },\n  "b": {\n    "x": 1\n  }\n}\n')
        cyclic = {}
        cyclic['self'] = cyclic
        with self.assertRaises(ValueError):
            packet.render(cyclic)
        loop = []
        loop.append(loop)
        with self.assertRaises(ValueError):
            packet.render({'a': loop})


if __name__ == '__main__':
    unittest.main()
