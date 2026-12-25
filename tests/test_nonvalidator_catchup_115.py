"""Node #115 non-validator catch-up poll. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import nonvalidator_catchup_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-nonvalidator-catchup-115/evidence.json'


class NonvalidatorCatchupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_shape(self):
        self.assertEqual(self.result['sha256'], packet.SHA256)
        self.assertIn('counter >= 6', self.result['caught_up']['requires'])
        self.assertIn('% 10 == 0', self.result['not_caught_up_log']['when'])
        self.assertFalse(self.result['gates_changed'])

    def test_committed_packet_matches(self):
        self.assertEqual(packet.render(self.result), PACKET.read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(packet.main(['--out', tmp, '--check']), 0)

    def _patch(self, va, new):
        broken = bytearray(self.data)
        sec = next(s for s in sections(self.data)
                   if s['type'] != 8 and s['address'] <= va < s['address'] + s['size'])
        off = sec['offset'] + va - sec['address']
        broken[off:off + len(new)] = new
        return bytes(broken)

    def _rejects(self, data):
        with self.assertRaises(ValueError):
            packet.bind(data, self.fdes)

    def test_block_threshold_rejected(self):
        # cmp rax, 6 -> cmp rax, 7
        self._rejects(self._patch(0x2b1e652 + 3, b'\x07'))

    def test_lag_seconds_rejected(self):
        # mov edx, 2 -> 3
        self._rejects(self._patch(0x2b1e682 + 1, b'\x03'))

    def test_lag_nanos_rejected(self):
        # 500000000 -> 500000001
        self._rejects(self._patch(0x2b1e692 + 1, b'\x01'))

    def test_date_compare_rejected(self):
        # setg -> setge
        self._rejects(self._patch(0x2b1e74a + 1, b'\x9d'))

    def test_fraction_compare_rejected(self):
        # jbe -> jb (caught up on equal time)
        self._rejects(self._patch(0x2b1e795, b'\x72'))

    def test_log_period_rejected(self):
        # % 10 divisor constant changed
        self._rejects(self._patch(0x2b1e7ba + 2, b'\x9b'))

    def test_saturation_rejected(self):
        # cmove -> cmovne
        self._rejects(self._patch(0x2b1e605 + 2, b'\x45'))

    def test_message_rejected(self):
        # change one byte of the not-caught-up message
        self._rejects(self._patch(0x606039 + 34, b'P'))



class ExactTypeControls(unittest.TestCase):
    def test_exact_operands(self):
        class Va(int):
            pass
        class Keys(list):
            pass
        class Text(str):
            pass
        class Got(tuple):
            pass
        class Map(dict):
            pass
        class Blob(bytes):
            pass
        class Real(float):
            pass
        class Buf(bytearray):
            pass
        self.assertEqual(packet.movabs(0xb9, 1), '48b90100000000000000')
        self.assertEqual(packet.render({'b': 1}), b'{\n  "b": 1\n}\n')
        for fn, args in ((packet.movabs, (Va(0xb9), 1)),
                         (packet.movabs, (True, 1)),
                         (packet.movabs, (0xb9, Va(1))),
                         (packet.call_census, (Blob(b''), (5,))),
                         (packet.call_census, (bytearray(b''), (5,))),
                         (packet.call_census, (b'', Keys([5]))),
                         (packet.bind, (Blob(b''), [])),
                         (packet.bind, (b'', Keys([]))),
                         (packet.render, (Map({'b': 1}),))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)

    def test_movabs_native_widths(self):
        # reg_byte is one opcode byte, value the imm64 qword: wider
        # or negative spellings refuse with ValueError instead of
        # leaking struct.error / bytes()'s range error, while the
        # widest in-range spellings still encode.
        self.assertEqual(packet.movabs(0xFF, (1 << 64) - 1),
                         '48ffffffffffffffffff')
        self.assertEqual(packet.movabs(0, 0), '48000000000000000000')
        for args in ((0x100, 1), (-1, 1), (0xB9, -1), (0xB9, 1 << 64)):
            with self.assertRaisesRegex(ValueError, 'byte reg_byte'):
                packet.movabs(*args)


class NonvalidatorCatchupRenderExactTest(unittest.TestCase):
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


if __name__ == '__main__':
    unittest.main()
