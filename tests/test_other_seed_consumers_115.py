"""Qword-width controls for the seed-consumer counts in other_seed_consumers_115.

Every _count caller reads its count from a qword field/register in #115
(descent level entries, sampler remaining nodes, the ZSTD divisor at
*(arg2+0x20), the rdx bitmap count, *(this+0x30) table count), so a
count above 2**64 - 1 is one no native operand can spell. log2_byte
already wraps its count to qword width, so accepting a wider count
also made bitmap_start/bitmap_word_count derive the log2 byte from a
different count than the modulus used.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import other_seed_consumers_115 as subject

QWORD_MAX = (1 << 64) - 1
SEED = 12345


class CountWidthTests(unittest.TestCase):
    def test_counts_above_qword_refused(self):
        for bad in (QWORD_MAX + 1, QWORD_MAX + 2, 1 << 65):
            with self.assertRaisesRegex(ValueError, "exact positive count"):
                subject.descent_pick(SEED, bad)
            with self.assertRaisesRegex(ValueError, "exact positive count"):
                subject.sampler_step(SEED, bad, 1)
            with self.assertRaisesRegex(ValueError, "exact positive count"):
                subject.zstd_gate(SEED, bad)
            with self.assertRaisesRegex(ValueError, "exact positive count"):
                subject.bitmap_start(SEED, bad)
            with self.assertRaisesRegex(ValueError, "exact positive count"):
                subject.bitmap_word_count(bad)

    def test_qword_counts_unchanged(self):
        cur = subject.mersenne_step(SEED)
        self.assertEqual(subject.descent_pick(SEED, QWORD_MAX),
                         (cur, cur % QWORD_MAX))
        self.assertEqual(subject.descent_pick(SEED, 7), (cur, cur % 7))
        self.assertEqual(subject.zstd_gate(SEED, 1), (cur, True))
        self.assertEqual(subject.bitmap_start(SEED, 32),
                         (cur, cur % 32, subject.log2_byte(32)))
        self.assertEqual(subject.bitmap_word_count(32),
                         ((32 - 1) >> subject.log2_byte(32)) // 32 + 1)
        for bad in (0, -1, True, 1.0):
            with self.assertRaisesRegex(ValueError, "exact positive count"):
                subject.descent_pick(SEED, bad)


if __name__ == "__main__":
    unittest.main()
