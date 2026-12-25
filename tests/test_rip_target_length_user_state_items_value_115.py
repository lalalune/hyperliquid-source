"""Node #115: rip_target length must be exactly prefix + rel32.

Both tools decoded the target as va + length + rel32 with the
rel32 read right after the prefix, but accepted any length that
left room for it: reading the 7-byte lea rsi,[rip+disp32] with
length 8 silently reported target + 1 (length 9: target + 2),
and the 5-byte call rel32 with length 6 reported target + 1.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
import user_state_items_115 as items
import user_state_value_115 as value

# (module, lea va, lea target, call va, call target)
SITES = ((items, 0x448AF18, 0x7D082F, 0x4664AAB, items.PP_ITEMS),
         (value, 0x3BEAD84, 0x7BA759, 0x3BEADDF, value.I64_WRITER))


class RipTargetLengthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(items.TARGET, manifest_item(ROOT, items.RELATIVE))
        cls.data = items.TARGET.read_bytes()

    def test_exact_lengths_decode_real_targets(self):
        for packet, lea_va, lea_target, call_va, call_target in SITES:
            self.assertEqual(
                packet.rip_target(self.data, lea_va, b'\x48\x8d\x35', 7),
                lea_target)
            self.assertEqual(
                packet.rip_target(self.data, call_va, b'\xe8', 5),
                call_target)
            packet.bind(self.data)

    def test_longer_length_refused_not_shifted(self):
        for packet, lea_va, _lt, call_va, _ct in SITES:
            for length in (8, 9, 15):
                with self.subTest(module=packet.__name__, length=length):
                    with self.assertRaises(ValueError):
                        packet.rip_target(
                            self.data, lea_va, b'\x48\x8d\x35', length)
            with self.assertRaises(ValueError):
                packet.rip_target(self.data, call_va, b'\xe8', 6)

    def test_shorter_length_refused(self):
        for packet, lea_va, _lt, call_va, _ct in SITES:
            for length in (6, 3, 0, -1):
                with self.subTest(module=packet.__name__, length=length):
                    with self.assertRaises(ValueError):
                        packet.rip_target(
                            self.data, lea_va, b'\x48\x8d\x35', length)
            with self.assertRaises(ValueError):
                packet.rip_target(self.data, call_va, b'\xe8', 4)


if __name__ == '__main__':
    unittest.main()
