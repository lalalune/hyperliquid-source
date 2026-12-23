"""Type-4 (mulmix) checksum beyond the XXH3 short branches.

The dispatcher calls XXH3_64bits(data, n - 1) for any n, so a
realistic block longer than 17 bytes must produce the checksum
instead of raising "not modelled". Expected values are
(u32)XXH3_64bits(data[:-1]) ^ (data[-1] * 0x6b9083d9) with the
XXH3_64bits values taken from the system libxxhash 0.8.2 oracle
(the same oracle tools/xxh3_hashlong_64b115.py cites) over
data[i] = (7*i + n) & 0xff.
"""
import unittest

from tools import checksum115 as m


def pattern(n):
    return bytes((7 * i + n) & 0xFF for i in range(n))


class MulmixLongTests(unittest.TestCase):
    def test_type4_beyond_short_branches(self):
        # 18/64/100: helper lengths 17/63/99 (mid-size arm);
        # 129/200: helper 128/199; 241: helper 240; 1024: hashLong.
        expected = {
            18: 0x3DFE20FE,
            64: 0xE093D72A,
            100: 0x534B1ADB,
            129: 0xCB53513D,
            200: 0x1CCC67EC,
            241: 0xB8980D6B,
            1024: 0x461F6D6E,
        }
        for n, want in expected.items():
            self.assertEqual(m.compute_checksum(4, pattern(n)), want, n)
            self.assertEqual(
                m.compute_checksum_reference(4, pattern(n),
                                             m.build_table()),
                want, n)

    def test_xxh3_64bits_known_values(self):
        self.assertEqual(m.xxh3_64bits(b''), 0x2D06800538D394C2)
        self.assertEqual(m.xxh3_64bits(pattern(100)),
                         0x6E2AE3AF09FCBD6D)
        self.assertEqual(m.xxh3_64bits(pattern(1024)),
                         0xDC5ACF0B043C445B)

    def test_short_lengths_unchanged(self):
        self.assertEqual(m.compute_checksum(4, b''), 0)
        self.assertEqual(m.compute_checksum(4, b'abc'), 0xBC378FB7)


if __name__ == '__main__':
    unittest.main()
