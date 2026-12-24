"""Controls for the node #115 ComputeBuiltinChecksum dispatcher."""
import hashlib
import random
import tempfile
from pathlib import Path
import unittest

from tools import checksum115 as m


class ChecksumTests(unittest.TestCase):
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

    def test_extend_check_values(self):
        # Known CRC32C vectors anchor both extend implementations.
        self.assertEqual(m.extend_bitwise(0, b'123456789'), 0xE3069283)
        self.assertEqual(m.extend_table(0, b'123456789', self.table),
                         0xE3069283)
        self.assertEqual(m.extend_bitwise(0, b'a'), 0xC1D04330)
        self.assertEqual(m.extend_table(0, b'a', self.table), 0xC1D04330)
        self.assertEqual(m.extend_bitwise(0, b'\x00'), 0x527D5351)
        self.assertEqual(m.extend_bitwise(0, b''), 0)
        self.assertEqual(m.extend_bitwise(0x12345678, b''), 0x12345678)

    def test_mask(self):
        self.assertEqual(m.mask(0), 0xA282EAD8)
        self.assertEqual(m.mask(0xFFFFFFFF), 0xA282EAD7)
        # ror32(1, 15) = 1 << 17, plus the constant.
        self.assertEqual(m.mask(1), (0x20000 + 0xA282EAD8) & 0xFFFFFFFF)
        # The binary expresses the same Mask as ror32 minus 0x5d7d1528.
        for crc in (0, 1, 0xE3069283, 0xFFFFFFFF, 0x12345678):
            self.assertEqual(m.mask(crc), m.mask_via_sub(crc))

    def test_xxh32_check_values(self):
        self.assertEqual(m.xxh32_oneshot(b'', 0), 0x02CC5D05)
        self.assertEqual(m.xxh32_oneshot(b'a', 0), 0x550D7456)
        self.assertEqual(m.xxh32_oneshot(b'abc', 0), 0x32D153FF)

    def test_xxh64_check_values(self):
        self.assertEqual(m.xxh64_oneshot(b'', 0) & 0xFFFFFFFF, 0x51D8E999)
        self.assertEqual(m.xxh64_oneshot(b'a', 0) & 0xFFFFFFFF, 0xA98C6E5B)

    def test_xxh3_check_values(self):
        self.assertEqual(m.xxh3_64_short(b''), 0x2D06800538D394C2)
        self.assertEqual(m.xxh3_64_short(b'a'), 0xE6C632B61E964E1F)

    def test_dispatch_check_values(self):
        self.assertEqual(m.compute_checksum(1, b'123456789'), 0xC78AB0E5)
        self.assertEqual(m.compute_checksum(1, b''), 0xA282EAD8)
        self.assertEqual(m.compute_checksum(2, b'a'), 0x550D7456)
        self.assertEqual(m.compute_checksum(3, b''), 0x51D8E999)
        self.assertEqual(m.compute_checksum(3, b'a'), 0xA98C6E5B)
        self.assertEqual(m.compute_checksum(4, b''), 0)
        # Type 4, n == 1: (u32) XXH3_64bits(b"") ^ (0x61 * 0x6b9083d9).
        self.assertEqual(m.compute_checksum(4, b'a'),
                         (0x38D394C2 ^ (0x61 * 0x6B9083D9 & 0xFFFFFFFF))
                         & 0xFFFFFFFF)
        self.assertEqual(m.compute_checksum(4, b'abc'), 0xBC378FB7)
        self.assertEqual(m.compute_checksum(0, b'abc'), 0)
        self.assertEqual(m.compute_checksum(5, b'abc'), 0)
        self.assertEqual(m.compute_checksum(7, b'abc'), 0)

    def test_model_matches_reference_on_all_cases(self):
        cases = m.generate_cases()
        self.assertEqual(len(cases), m.CASE_COUNT)
        rows = m.run_cases(cases, self.table)
        self.assertEqual(len(rows), m.CASE_COUNT)
        self.assertEqual(
            m.case_aggregate(rows),
            '60328b51e92acd9aca52afea99709d090534f8109ec172dd371d2dd066fd9647')

    def test_mask_sub_site_in_text(self):
        secs = m.unique_sections(self.data)
        self.assertIn(m.MASK_SUB_SITE,
                      m.mask_sub_sites(self.data, secs))

    def test_callee_body_hashes(self):
        self.assertEqual(self.checked['callee_hashes']['xxh32'], m.XXH32_BODY)
        self.assertEqual(self.checked['callee_hashes']['xxh64'], m.XXH64_BODY)
        self.assertEqual(self.checked['callee_hashes']['xxh3'], m.XXH3_BODY)
        self.assertEqual(self.checked['body_hash'],
                         m.CENSUS_BODY['function'])

    def test_windows_reject_corruption(self):
        for label, start, end in m.WINDOWS:
            with self.subTest(window=label):
                self.alter(start, end - start, m.verify)

    def test_regenerated_packet_matches_committed(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / 'packet'
            m.generate(bytes(self.data), dest)
            for name in ('windows.tsv', 'cases.tsv',
                         'result.json', 'records.json'):
                committed = (m.PACKET / name).read_bytes()
                fresh = (dest / name).read_bytes()
                self.assertEqual(fresh, committed, name)



def _pinned_constants_refused_1315():
    # MASK_CONST rebound shifted masked CRCs, POLY rebound folded
    # another CRC, xxhash primes/secret rebound changed digests,
    # MASK32/MASK64 rebound moved word bounds, arm/dispatch extents
    # rebound attested other bodies, DIGEST rebound moved the identity;
    # any name deleted crashed raw or passed unchecked.
    from tools import checksum115 as mod
    names = ('DIGEST', 'POLY', 'MASK_CONST', 'MASK_SUB_IMMEDIATE',
             'MASK_SUB_SITE', 'MULMIX_IMUL', 'FUNCTION_START',
             'FUNCTION_END', 'CRC32C_ARM_START', 'CRC32C_ARM_END',
             'XXHASH_ARM_START', 'XXHASH_ARM_END', 'MULMIX_ARM_START',
             'MULMIX_ARM_END', 'XXHASH64_ARM_START', 'XXHASH64_ARM_END',
             'DEFAULT_ARM_START', 'DEFAULT_ARM_END', 'EXTEND_STUB',
             'EXTEND_STUB_END', 'FNPTR_SLOT', 'XXH32_START', 'XXH32_END',
             'XXH64_START', 'XXH64_END', 'XXH3_START', 'XXH3_END',
             'CASE_COUNT', 'CASE_SEED', 'MAX_MULMIX_LEN', 'MASK32',
             'MASK64', 'P1_32', 'P2_32', 'P3_32', 'P4_32', 'P5_32',
             'P1_64', 'P2_64', 'P3_64', 'P4_64', 'P5_64', 'AVALANCHE_MUL',
             'RRMXMX_MUL', 'EMPTY_HASH', 'SECRET_WORDS', 'C1_9TO16',
             'C2_9TO16', 'BITFLIP_4TO8', 'BITFLIP_1TO3', 'CENSUS_BODY',
             'XXH32_BODY', 'XXH64_BODY', 'XXH3_BODY', 'WINDOWS',
             'DISPATCH', 'BOUNDARY_LENGTHS', 'BOUNDARY_LENGTHS_MULMIX')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.mask(0)
        except ValueError as exc:
            assert 'not the pinned value' in str(exc), exc
        else:
            raise AssertionError('tampered constant accepted')
    try:
        for field in names:
            setattr(mod, field, object())
            try:
                refused()
            finally:
                setattr(mod, field, saved[field])
        mod.DISPATCH = ()
        try:
            refused()
        finally:
            mod.DISPATCH = saved['DISPATCH']
        del mod.MASK_CONST
        try:
            refused()
        finally:
            mod.MASK_CONST = saved['MASK_CONST']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.mask(0) == 0xA282EAD8
    assert mod.extend_bitwise(0, b'123456789') == 0xE3069283
    assert mod.xxh32_oneshot(b'abc', 0) == 0x32D153FF
    assert mod.xxh64_oneshot(b'', 0) & 0xFFFFFFFF == 0x51D8E999
    assert mod.compute_checksum(1, b'123456789') == 0xC78AB0E5
    assert mod.compute_checksum(0, b'abc') == 0
    assert mod.rol32(0x80000000, 1) == 1


class PinnedConstantsRefused1315(unittest.TestCase):
    def test_pinned_constants_refused_1315(self):
        _pinned_constants_refused_1315()

if __name__ == '__main__':
    unittest.main()
