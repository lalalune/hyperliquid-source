"""Exact u64 VA-width tests for parent_mode_bytes_115 scan helpers."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import parent_mode_bytes_115 as packet  # noqa: E402

MASK64 = (1 << 64) - 1


class _Int(int):
    pass


class U64WidthTests(unittest.TestCase):
    def test_dynsym_slot_must_be_u64(self):
        for slot in (-1, MASK64 + 1, True, _Int(0x64e11e8), 1.0, 'x'):
            with self.subTest(slot=slot):
                with self.assertRaisesRegex(ValueError, 'u64 slot'):
                    packet.dynsym_name(b'', slot)

    def test_store_scan_range_must_be_u64(self):
        # A negative lo sliced code[lo-base:...] from the tail and a
        # wider-than-qword hi silently scanned a range never spelled.
        for lo, hi in ((-1, 10), (0, MASK64 + 2), (True, 10),
                       (_Int(0), 10), (10, 10), (10, 9)):
            with self.subTest(lo=lo, hi=hi):
                with self.assertRaisesRegex(ValueError, 'u64 lo < hi'):
                    packet.writes_248(b'', lo, hi)

    def test_call_targets_must_be_u64(self):
        for targets in ([-1], [MASK64 + 1], [True], [_Int(0x2aeaef0)]):
            with self.subTest(targets=targets):
                with self.assertRaisesRegex(ValueError, 'unique u64 targets'):
                    packet.call_census(b'', targets)

    def test_exact_render_unchanged(self):
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')


if __name__ == '__main__':
    unittest.main()
