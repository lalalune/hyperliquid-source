"""The hash_linkedlist holder's +0x28 field is a dword.

research/work-items/RE-001-skiplist-holder-115/hash_factory_ctor.txt
(ctor 0x605f150) keeps only the low half of the fifth argument and
stores four bytes:

    605f160: mov %r8d,%r14d
    605f1d8: mov %r14d,0x28(%rbx)

The neighbouring +0x20 and +0x30 stores are qwords (0x605f1d4,
0x605f1dc), so only +0x28 wraps at 32 bits.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from skiplist_holder_115 import build_hashlink_holder, setter_hash  # noqa: E402


class HashHolderField28Width(unittest.TestCase):
    def test_field_28_drops_the_high_dword(self):
        for r8, stored in ((1 << 32, 0),
                           ((1 << 32) | 0x100, 0x100),
                           ((1 << 64) - 1, 0xFFFFFFFF),
                           (-1, 0xFFFFFFFF)):
            with self.subTest(r8=r8):
                holder = build_hashlink_holder(7, r8=r8)
                self.assertEqual(holder.field_0x28, stored)

    def test_dword_values_are_unchanged(self):
        for r8 in (0, 1, 0x100, 0x80000000, 0xFFFFFFFF):
            with self.subTest(r8=r8):
                holder = build_hashlink_holder(7, r8=r8)
                self.assertEqual(holder.field_0x28, r8)

    def test_neighbouring_qwords_keep_their_high_dword(self):
        wide = (1 << 63) | 5
        holder = build_hashlink_holder(wide, rsi=wide)
        self.assertEqual(holder.field_0x20, wide)
        self.assertEqual(holder.field_0x30, wide)

    def test_setter_constant_is_unchanged(self):
        # 0x6193453: mov $0x100,%r8d
        self.assertEqual(setter_hash("hash_linkedlist:9", [None]).field_0x28,
                         0x100)


if __name__ == "__main__":
    unittest.main()
