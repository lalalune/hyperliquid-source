"""Exact image/address/index spellings for spot_user_states_115.

The verifier reads fixed bytes at fixed ELF addresses: a bytes
subclass can spell different bytes than the section walk reads,
bool/float address or size spellings alias native widths, and a
negative field-table index reads before the table. All refuse
with ValueError; exact inputs keep the pinned behaviour.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
import spot_user_states_115 as packet


class EvilBytes(bytes):
    pass


class EvilBytearray(bytearray):
    pass


class EvilInt(int):
    pass


class _LyingMeta(type):
    def __eq__(cls, other):
        return True


class ForgedBytes(bytes, metaclass=_LyingMeta):
    pass


class ExactSpellingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()

    def test_valid_controls_unchanged(self):
        self.assertEqual(len(packet.read_va(self.data, packet.DECODER, 1)), 1)
        self.assertEqual(packet.read_va(self.data, packet.DECODER, 4),
                         bytes(packet.read_va(bytearray(self.data),
                                              packet.DECODER, 4)))
        for index in range(4):
            self.assertIn(packet.table_entry(self.data, index),
                          [arm for arm, _, _ in packet.ARMS.values()])
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')

    def test_image_must_be_exact(self):
        for bad in (EvilBytes(self.data), EvilBytearray(self.data),
                    ForgedBytes(self.data),
                    list(self.data), 'image', memoryview(self.data), None):
            with self.assertRaises(ValueError):
                packet.read_va(bad, packet.DECODER, 1)
            with self.assertRaises(ValueError):
                packet.bind(bad)
            with self.assertRaises(ValueError):
                packet.no_missing(bad)
            with self.assertRaises(ValueError):
                packet.holders(bad)

    def test_address_and_size_must_be_exact(self):
        for bad in (True, 1.0, '0x31541c0', EvilInt(packet.DECODER),
                    -1, 1 << 64, None):
            with self.assertRaises(ValueError):
                packet.read_va(self.data, bad, 1)
            with self.assertRaises(ValueError):
                packet.relocation(self.data, bad)
        for bad in (True, 1.0, -1, None):
            with self.assertRaises(ValueError):
                packet.read_va(self.data, packet.DECODER, bad)

    def test_table_index_must_be_exact_and_in_range(self):
        for bad in (True, 1.0, EvilInt(1), -1, 4, None):
            with self.assertRaises(ValueError):
                packet.table_entry(self.data, bad)

    def test_text_and_render_spellings(self):
        for bad in (bytearray(b'x'), 'x', None):
            with self.assertRaises(ValueError):
                packet.text(self.data, packet.EXPECTED_TEXT, bad)

        class EvilDict(dict):
            pass

        for bad in ([], 'x', EvilDict(), None):
            with self.assertRaises(ValueError):
                packet.render(bad)


if __name__ == '__main__':
    unittest.main()
