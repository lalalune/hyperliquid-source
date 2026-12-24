"""Controls for the node #115 ROCKSDB_XXH64 one-shot function."""
import hashlib
import random
import tempfile
from pathlib import Path
import unittest

from tools import xxh64_oneshot115 as m


class XXH64OneshotTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = bytearray(m.TARGET.read_bytes())
        cls.checked = m.verify(bytes(cls.data))

    def alter(self, va, size, fn):
        secs = m.unique_sections(bytes(self.data))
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

    def test_xxh64_check_values(self):
        # Published XXH64 vectors anchor the model and the reference.
        self.assertEqual(m.xxh64_model(b'', 0), 0xEF46DB3751D8E999)
        self.assertEqual(m.xxh64_model(b'a', 0), 0xD24EC4F1A98C6E5B)
        self.assertEqual(m.xxh64_model(b'abc', 0), 0x44BC2CF5AD770999)
        self.assertEqual(m.xxh64_reference(b'', 0), 0xEF46DB3751D8E999)
        self.assertEqual(m.xxh64_reference(b'a', 0), 0xD24EC4F1A98C6E5B)
        self.assertEqual(m.xxh64_reference(b'abc', 0), 0x44BC2CF5AD770999)
        # Computed values both implementations agree on.
        self.assertEqual(m.xxh64_model(b'123456789', 0), 0x8CB841DB40E6AE83)
        self.assertEqual(m.xxh64_model(bytes(range(32)), 0),
                         0xCBF59C5116FF32B4)
        self.assertEqual(m.xxh64_model(bytes(range(33)), 0),
                         0x0C535D1ACAFB8EAD)
        self.assertEqual(m.xxh64_model(bytes(range(64)), 1),
                         0x3CE5BDF7575926C0)
        self.assertEqual(m.xxh64_model(bytes(0xAB for _ in range(1024)), 0),
                         0x31C5118D25963EC5)
        self.assertEqual(m.xxh64_model(b'', 1), 0xD5AFBA1336A3BE4B)

    def test_null_branch(self):
        # Null input: h = seed + P5 + n, avalanche, no buffer load.
        self.assertEqual(m.xxh64_null(0, 0), 0xEF46DB3751D8E999)
        self.assertEqual(m.xxh64_null(0, 9), 0xD5DD67EC9A0B4DFA)
        # The null rule with length 0 is the empty-input value.
        self.assertEqual(m.xxh64_null(1, 0), m.xxh64_model(b'', 1))
        # ... and differs from the non-null value for the same length.
        self.assertNotEqual(m.xxh64_null(0, 9),
                            m.xxh64_model(b'\x00' * 9, 0))

    def test_model_matches_references_on_all_cases(self):
        cases = m.generate_cases()
        self.assertEqual(len(cases), m.CASE_COUNT)
        rows = m.run_cases(cases)
        self.assertEqual(len(rows), m.CASE_COUNT)
        self.assertEqual(
            m.case_aggregate(rows),
            'cceb1459ff06f7a0c738d43b2c2453880a36604fb6b01195babdad808f556365')

    def test_streaming_chunked_feeds(self):
        rng = random.Random(20261109)
        for length in (0, 1, 31, 32, 33, 64, 65, 100, 1024):
            data = bytes(rng.randrange(256) for _ in range(length))
            for seed in (0, 1, 0x0123456789ABCDEF):
                stream = m.XXH64Stream(seed)
                # Feed byte-by-byte on short inputs, in thirds otherwise.
                step = 1 if length < 64 else max(1, length // 3)
                for i in range(0, length, step):
                    stream.update(data[i:i + step])
                self.assertEqual(stream.digest(),
                                 m.xxh64_model(data, seed))

    def test_prime_immediates_and_p1p2(self):
        secs = m.unique_sections(bytes(self.data))
        for name, site, value in m.PRIME_SITES:
            self.assertEqual(m._movabs_immediate(bytes(self.data), secs, site),
                             value, name)
        self.assertEqual(m._movabs_immediate(self.data, secs, m.P1P2_SITE),
                         m.P1_TIMES_P2)
        self.assertEqual(m.P1_TIMES_P2, (m.P1 * m.P2) & m.MASK64)

    def test_fde_extent_and_body_hash(self):
        self.assertEqual(m.fde_extent(bytes(self.data), m.FUNCTION_START),
                         (m.FUNCTION_START, m.FUNCTION_END))
        self.assertEqual(self.checked['body_hash'], m.CENSUS_BODY)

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


class StridedInputTests(unittest.TestCase):
    """Model-only spellings; no captured target is opened."""

    def test_strided_or_multidim_input_refused(self):
        # The short path read gathered bytes (hashing b'abc' for
        # the strided view of b'aXbXcX'); longer strided views and
        # 2-D views crashed raw in struct/indexing. The streaming
        # update compacted/flattened via bytes(data).
        for data in (memoryview(b'aXbXcX')[::2],
                     memoryview(b'abc')[::-1],
                     memoryview(b'abcd').cast('B', [2, 2])):
            with self.assertRaises(ValueError):
                m.xxh64_model(data)
            with self.assertRaises(ValueError):
                m.xxh64_reference(data)
            with self.assertRaises(ValueError):
                m.XXH64Stream(0).update(data)
        self.assertEqual(m.xxh64_model(memoryview(b'abc')),
                         0x44BC2CF5AD770999)
        stream = m.XXH64Stream(0)
        stream.update(memoryview(b'abc'))
        self.assertEqual(stream.digest(), 0x44BC2CF5AD770999)


class ExactSeedAndDataTests(unittest.TestCase):
    """Model-only spellings; no captured target is opened."""

    def test_seed_and_length_must_be_exact_ints(self):
        # True aliased seed 1 in the model, the reference, the null
        # rule and the stream; 1.0 crashed raw in the mask; a bool
        # length aliased length 1 in the null rule.
        class Seed(int):
            pass

        for seed in (True, 1.0, Seed(1), '1'):
            with self.assertRaises(ValueError):
                m.xxh64_model(b'abc', seed)
            with self.assertRaises(ValueError):
                m.xxh64_reference(b'abc', seed)
            with self.assertRaises(ValueError):
                m.xxh64_null(seed, 0)
            with self.assertRaises(ValueError):
                m.XXH64Stream(seed)
        for length in (True, 1.0, '9'):
            with self.assertRaises(ValueError):
                m.xxh64_null(0, length)
        # Exact ints still wrap at the native u64/usize width.
        self.assertEqual(m.xxh64_model(b'', 1 << 64), 0xEF46DB3751D8E999)
        self.assertEqual(m.xxh64_model(bytes(range(64)), (1 << 64) + 1),
                         m.xxh64_model(bytes(range(64)), 1))
        self.assertEqual(m.xxh64_null(0, 1 << 64), m.xxh64_null(0, 0))

    def test_data_must_be_a_byte_buffer(self):
        # A list/tuple of ints hashed as its bytes on the short
        # path; a str crashed raw; signed/wide-element views read
        # values no byte buffer holds.
        class Buffer(bytes):
            pass

        for data in ([97, 98, 99], (97, 98, 99), 'abc', Buffer(b'abc'),
                     memoryview(b'abcdef').cast('H'),
                     memoryview(b'abc').cast('b')):
            with self.assertRaises(ValueError):
                m.xxh64_model(data)
            with self.assertRaises(ValueError):
                m.xxh64_reference(data)
            with self.assertRaises(ValueError):
                m.XXH64Stream(0).update(data)
        # The pinned spellings hash exactly as before.
        self.assertEqual(m.xxh64_model(bytearray(b'abc')),
                         0x44BC2CF5AD770999)
        self.assertEqual(m.xxh64_model(memoryview(b'abc')),
                         0x44BC2CF5AD770999)
        stream = m.XXH64Stream(0)
        stream.update(bytearray(b'ab'))
        stream.update(memoryview(b'c'))
        self.assertEqual(stream.digest(), 0x44BC2CF5AD770999)


class ExactRol64GuardTests(unittest.TestCase):
    def test_rol64_rejects_non_exact_int_and_bad_count(self):
        class Word(int):
            pass
        self.assertEqual(m.rol64(1, 1), 2)
        self.assertEqual(m.rol64(1, 63), 1 << 63)
        self.assertEqual(m.rol64(0xFFFFFFFFFFFFFFFF, 63), 0xFFFFFFFFFFFFFFFF)
        for args in ((True, 1), (1, True), (Word(1), 1), (1, Word(1)),
                     (1, -1), (1, 64), (1, 65), (-1, 0), (1 << 64, 0),
                     ((1 << 64) | 1, 1)):
            with self.assertRaisesRegex(ValueError, "rol64"):
                m.rol64(*args)




import unittest as _unittest_2215
def _pinned_constants_refused_2215():
    # P5 rebound to 0 hashed the empty input to 0 instead of the golden
    # vector; P1 deleted was never read on the short arm.
    from tools import xxh64_oneshot115 as mod
    names = ('MASK64', 'P1', 'P2', 'P3', 'P4', 'P5', 'P1_TIMES_P2',)
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.xxh64_model(b'', 0)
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
        mod.P5 = 0
        try:
            refused()
        finally:
            mod.P5 = saved['P5']
        del mod.P1
        try:
            refused()
        finally:
            mod.P1 = saved['P1']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.xxh64_model(b'', 0) == 0xEF46DB3751D8E999
    assert mod.xxh64_null(0, 0) == 0xEF46DB3751D8E999



class PinnedConstantsRefused2215(_unittest_2215.TestCase):
    def test_pinned_constants_refused_2215(self):
        _pinned_constants_refused_2215()

if __name__ == '__main__':
    unittest.main()
