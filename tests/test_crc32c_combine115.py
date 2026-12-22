"""Controls for the node #115 RocksDB CRC32C combine reconstruction."""
import hashlib
import random
import tempfile
from pathlib import Path
import unittest

from tools import crc32c_combine115 as m


class Crc32cCombineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = bytearray(m.TARGET.read_bytes())
        cls.checked = m.verify(cls.data)
        cls.table = cls.checked['table']

    def alter(self, va, size, fn):
        secs = m.unique_sections(self.data)
        pos = m.file_offset(secs, va, size)
        original = bytes(self.data[pos:pos + size])
        try:
            self.data[pos] ^= 1
            with self.assertRaises(ValueError):
                fn(bytes(self.data))
        finally:
            self.data[pos:pos + size] = original

    def test_authentication_and_no_verify_on_bad_digest(self):
        m.authenticate(self.data)
        with self.assertRaises(ValueError):
            m.authenticate(b'not the target')

    def test_table_structure(self):
        factors = m.table_factors(self.table)
        self.assertEqual(factors[0], m.advance(1, 4))
        for i in range(61):
            self.assertEqual(m.mul_poly(factors[i], factors[i]),
                             factors[i + 1])
        self.assertEqual(self.table[62], 0)
        self.assertEqual(self.table[63], 0)

    def test_table_must_be_exact_64_u32_entries(self):
        # read_table returns a list of exactly 64 u32 entries. Spellings
        # that merely compare/mask equal -- an ignored 65th entry, bool
        # padding, an int subclass, a value above u32 that mul_loop masks
        # down, a tuple, or a short table a small len never indexes --
        # must not certify or drive the combine.
        class Entry(int):
            pass

        cases = [
            self.table + [0xDEADBEEF],
            self.table[:62] + [False, False],
            self.table[:62] + [Entry(0), 0],
            [self.table[0] | (1 << 32)] + self.table[1:],
            tuple(self.table),
            self.table[:10],
        ]
        for bad in cases:
            with self.assertRaisesRegex(ValueError, 'exact'):
                m.check_table(bad)
            with self.assertRaisesRegex(ValueError, 'exact'):
                m.crc32c_combine(0xFFFFFFFF, 0, 9, bad)

    def test_check_values(self):
        self.assertEqual(m.crc32c_combine(0, 0, 0, self.table), 0)
        for crc1, crc2 in ((0, 0), (1, 2), (0xFFFFFFFF, 0x12345678)):
            self.assertEqual(m.crc32c_combine(crc1, crc2, 0, self.table),
                             crc1 ^ crc2)
        self.assertEqual(
            m.crc32c_combine(0xFFFFFFFF, 0, 9, self.table), 0x441A975C)

    def test_len_is_read_at_usize_width(self):
        self.assertEqual(m.crc32c_combine(1, 0, 1 << 64, self.table), 1)
        self.assertEqual(m.crc32c_combine(0xFFFFFFFF, 0, (1 << 64) + 9, self.table), m.crc32c_combine(0xFFFFFFFF, 0, 9, self.table))
        self.assertEqual(m.crc32c_combine(1, 0, -1, self.table), m.crc32c_combine(1, 0, (1 << 64) - 1, self.table))
        for bad in (True, 1.5, 'a'):
            with self.assertRaises(ValueError):
                m.crc32c_combine(1, 0, bad, self.table)

    def test_crc_and_len_are_exact_ints(self):
        class AndAlias(int):
            def __and__(self, other):
                return 1

        class XorAlias(int):
            def __xor__(self, other):
                return 0x12345678

        class LenAlias(int):
            def __and__(self, other):
                return 9

        # A crc1 spelled 0 must not combine as crc1=1, a crc2 spelled 0
        # must not xor in 0x12345678, and a len spelled 0 must not
        # advance by 9 zero bytes.
        for args in ((AndAlias(0), 0, 0), (0, XorAlias(0), 0),
                     (0xFFFFFFFF, 0, LenAlias(0)), (True, 0, 0),
                     (0, False, 0)):
            with self.assertRaises(ValueError):
                m.crc32c_combine(*args, self.table)
            with self.assertRaises(ValueError):
                m.crc32c_combine_reference(*args)

    def test_split_concatenation(self):
        # Stored-form concatenation needs the extra advance(0xFFFFFFFF, n)
        # term; a bare ~combine(~s1, ~s2, n) is not the stored CRC.
        rng = random.Random(20261109)
        for _ in range(50):
            n1 = rng.randrange(0, 32)
            n2 = rng.randrange(0, 32)
            x = bytes(rng.randrange(256) for _ in range(n1))
            y = bytes(rng.randrange(256) for _ in range(n2))
            s1 = m.extend_stored_bitwise(0, x)
            s2 = m.extend_stored_bitwise(0, y)
            combined = m.crc32c_combine(~s1 & 0xFFFFFFFF,
                                        ~s2 & 0xFFFFFFFF, n2, self.table)
            self.assertEqual(
                ((~combined) & 0xFFFFFFFF) ^ m.advance(0xFFFFFFFF, n2),
                m.extend_stored_bitwise(0, x + y))
            # Raw-state reading: crc1 = raw state after X, crc2 = raw CRC
            # of Y from a zero initial state; the result is the raw state
            # after X || Y.
            raw_x = (~s1) & 0xFFFFFFFF
            raw_y_from_zero = (~m.extend_stored_bitwise(0xFFFFFFFF, y)) & 0xFFFFFFFF
            self.assertEqual(
                m.crc32c_combine(raw_x, raw_y_from_zero, n2, self.table),
                (~m.extend_stored_bitwise(0, x + y)) & 0xFFFFFFFF)

    def test_model_matches_reference_on_all_cases(self):
        cases = m.generate_cases()
        self.assertEqual(len(cases), m.CASE_COUNT)
        rows = m.run_cases(cases, self.table)
        self.assertEqual(len(rows), m.CASE_COUNT)
        self.assertEqual(
            m.case_aggregate(rows),
            '43ed075c833d623632c64bc6395fc49097144f05a621e3747312f9bfcef2fe0e')

    def test_windows_reject_corruption(self):
        for label, start, end in m.WINDOWS:
            with self.subTest(window=label):
                self.alter(start, end - start, m.verify)

    def test_tables_reject_corruption(self):
        for name, va, size in m.TABLES:
            with self.subTest(table=name):
                self.alter(va, size, m.verify)

    def test_regenerated_packet_matches_committed(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / 'packet'
            m.generate(bytes(self.data), dest)
            for name in ('tables.tsv', 'windows.tsv', 'cases.tsv',
                         'result.json', 'records.json'):
                committed = (m.PACKET / name).read_bytes()
                fresh = (dest / name).read_bytes()
                self.assertEqual(fresh, committed, name)


class ExactReferenceInputTests(unittest.TestCase):
    """Model-only spellings; no captured target is opened."""

    def test_reference_len_is_read_at_usize_width(self):
        # The reference must wrap len exactly as the combine does:
        # 1 << 64 is len 0, not 8 * 2**64 advance steps.
        self.assertEqual(m.crc32c_combine_reference(1, 0, 1 << 64), 1)
        self.assertEqual(m.crc32c_combine_reference(0xFFFFFFFF, 0, 9),
                         0x441A975C)

    def test_extend_requires_exact_u32_crc_and_byte_buffer(self):
        class Crc(int):
            pass

        class Buffer(bytes):
            pass

        for crc in (True, 1.0, Crc(1), -1, 1 << 32):
            with self.assertRaises(ValueError):
                m.extend_stored_bitwise(crc, b'123456789')
        for data in ([0x31, 0x32], (0x31, 0x32), '12', Buffer(b'12'),
                     memoryview(b'12')):
            with self.assertRaises(ValueError):
                m.extend_stored_bitwise(0, data)
        # The pinned spellings extend exactly as before.
        self.assertEqual(m.extend_stored_bitwise(0, b'123456789'),
                         0xE3069283)
        self.assertEqual(m.extend_stored_bitwise(0, bytearray(b'123456789')),
                         0xE3069283)

    def test_helpers_require_exact_u32_operands(self):
        # step/step_inv/advance/mul_loop/mul_poly model u32
        # registers: bool/subclass spellings aliased the value 1,
        # a float crashed raw in the shifts, bits above bit 31
        # shifted down into the state, and advance(True/-1)
        # aliased a one/zero byte count.
        class State(int):
            pass

        for fn in (m.step, m.step_inv):
            for bad in (True, 1.0, State(1), '1'):
                with self.assertRaises(ValueError):
                    fn(bad)
        for state, nbytes in ((True, 1), (State(1), 1), (1, True),
                              (1, -1), (1, 1.0)):
            with self.assertRaises(ValueError):
                m.advance(state, nbytes)
        for bad in (True, 1.0, State(1)):
            with self.assertRaises(ValueError):
                m.mul_loop(bad, 1)
            with self.assertRaises(ValueError):
                m.mul_loop(1, bad)
            with self.assertRaises(ValueError):
                m.mul_poly(bad, 1)
        # Wide exact ints read at native u32 width, as the
        # combine masks its crc operands; pinned values unchanged.
        self.assertEqual(m.step(1 << 32), m.step(0))
        self.assertEqual(m.step(1), 0x82F63B78)
        self.assertEqual(m.advance(1, 4), 0xDD45AAB8)
        self.assertEqual(m.mul_poly(1, 1), 1)

    def test_generate_cases_requires_exact_count_and_seed(self):
        for count in (True, -1, 1.5, '2'):
            with self.assertRaises(ValueError):
                m.generate_cases(count)
        for seed in (True, 1.5, 'seed'):
            with self.assertRaises(ValueError):
                m.generate_cases(2, seed)
        self.assertEqual(len(m.generate_cases(1)), 1)
        self.assertEqual(m.generate_cases(0), [])


if __name__ == '__main__':
    unittest.main()
