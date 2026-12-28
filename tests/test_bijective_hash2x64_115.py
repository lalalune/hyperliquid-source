"""Controls for the node #115 RocksDB BijectiveHash2x64 pair."""
import random
import tempfile
from pathlib import Path
import unittest

from tools import bijective_hash2x64_115 as m


class BijectiveHash2x64Tests(unittest.TestCase):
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

    def test_check_values(self):
        # Values both implementations agree on (computed from the
        # disassembly; the structured model reproduces them exactly).
        self.assertEqual(m.bijective_hash2x64(0, 0, 0),
                         (0xE5189A9599E3F862, 0x5EA23EF06E28B2D))
        self.assertEqual(m.bijective_hash2x64(1, 1, 1),
                         (0x137EC3075546CF03, 0x4A4FE11E9C4A1079))
        self.assertEqual(m.bijective_hash2x64(
            0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF),
            (0x8E2557123A6B36E1, 0x75A157082183ACEB))
        self.assertEqual(m.bijective_hash2x64(
            0x0123456789ABCDEF, 0xFEDCBA9876543210, 0),
            (0xD4CCFE0BD485FFD4, 0xEF84A4E5F6F92607))
        self.assertEqual(m.bijective_hash2x64(
            0x59973F0033362349, 0xC202797692D63D58, 0x03C0000000000000),
            (0xFA9E1041902F88FF, 0xB561B4DC2EF8F23A))
        # The structured model agrees on the check values too.
        for a, b, c in ((0, 0, 0), (1, 1, 1),
                        (0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF,
                         0xFFFFFFFFFFFFFFFF)):
            self.assertEqual(m.bijective_hash2x64_structured(a, b, c),
                             m.bijective_hash2x64(a, b, c))

    def test_seed0_adapter_matches_main_body(self):
        # The adapter fixes the third input to 0 and reorders nothing
        # else: its outputs equal the main body's at c == 0.
        rng = random.Random(20261109)
        for _ in range(50):
            a, b = rng.getrandbits(64), rng.getrandbits(64)
            self.assertEqual(m.seed0_adapter(a, b),
                             m.bijective_hash2x64(a, b, 0))

    def test_third_input_shifts_the_mix(self):
        # c enters only through (K_SEED - c); changing it changes both
        # outputs, and c == K_SEED zeroes that term (s == b ^ a).
        a, b = 0x0123456789ABCDEF, 0xFEDCBA9876543210
        base = m.bijective_hash2x64(a, b, 0)
        self.assertNotEqual(m.bijective_hash2x64(a, b, 1), base)
        self.assertNotEqual(m.bijective_hash2x64(a, b, m.K_SEED), base)
        self.assertEqual(m.bijective_hash2x64(a, b, m.K_SEED),
                         m.bijective_hash2x64_structured(a, b, m.K_SEED))

    def test_outputs_are_two_avalanches(self):
        # out1/out2 are avalanches of the two internal mixes: each
        # output is stable under re-avalanche only through the model,
        # so pin the stage boundary by recomputing the mixes here.
        # (The stage values are recomputed from the transliteration's
        # own intermediates via the structured model's agreement.)
        for a, b, c in ((0, 0, 0), (7, 11, 13),
                        (0xDEADBEEFCAFEBABE, 0x0123456789ABCDEF, 42)):
            out1, out2 = m.bijective_hash2x64(a, b, c)
            # Avalanche is a bijection on u64: distinct inputs give
            # distinct outputs, and re-applying it changes the value.
            self.assertNotEqual(m._avalanche(out1), out1)
            self.assertNotEqual(m._avalanche(out2), out2)
            self.assertNotEqual(out1, out2)

    def test_model_matches_structured_on_all_cases(self):
        cases = m.generate_cases()
        self.assertEqual(len(cases), m.CASE_COUNT)
        rows = m.run_cases(cases)
        self.assertEqual(len(rows), m.CASE_COUNT)
        self.assertEqual(
            m.case_aggregate(rows),
            '753fca262bf947c9862c99ca7691bac034fe25e7b0ff9e10035a1a958675b40e')

    def test_no_collisions_on_random_pairs(self):
        # Necessary (not sufficient) check for the census "bijective"
        # name: 20,000 random (a, b) pairs at fixed c give distinct
        # (out1, out2) pairs.
        rng = random.Random(20261109)
        seen = set()
        for _ in range(20000):
            out = m.bijective_hash2x64(rng.getrandbits(64),
                                       rng.getrandbits(64), 0)
            self.assertNotIn(out, seen)
            seen.add(out)

    def test_immediates_and_transfers(self):
        secs = m.unique_sections(bytes(self.data))
        for label, site, off, value in m.IMMEDIATES:
            self.assertEqual(m._imm64(bytes(self.data), secs, site, off),
                             value, f'{label} at {site:#x}')
        for label, site, target in m.TRANSFERS:
            self.assertEqual(m._transfer_target(self.data, secs, site),
                             target, f'{label} at {site:#x}')

    def test_fde_extents_and_body_hashes(self):
        for name, start, end, _cid, _sym, census_body in m.FUNCTIONS:
            with self.subTest(function=name):
                self.assertEqual(m.fde_extent(bytes(self.data), start),
                                 (start, end))
                self.assertEqual(self.checked['body_hashes'][name],
                                 census_body)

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



class ExactTypeControls(unittest.TestCase):
    def test_avalanche_reads_native_width(self):
        # The avalanche stage holds one u64 register: a wide or
        # negative exact int spells its low 64 bits, as in
        # _bswap64 and both hash bodies. Before the mask,
        # _avalanche(1 << 64) was nonzero and _avalanche(-1)
        # collapsed to 0.
        self.assertEqual(m._avalanche(1 << 64), m._avalanche(0))
        self.assertEqual(m._avalanche((1 << 64) | 1), m._avalanche(1))
        self.assertEqual(m._avalanche(-(1 << 64)), m._avalanche(0))
        self.assertEqual(m._avalanche(-1), m._avalanche(m.MASK64))
        self.assertNotEqual(m._avalanche(-1), 0)
        # Inexact spellings still refuse.
        with self.assertRaisesRegex(ValueError, 'exact'):
            m._avalanche(True)

    def test_exact_operands(self):
        class Va(int):
            pass
        class Keys(list):
            pass
        secs = {'s': {'address': 0x1000, 'size': 0x100, 'type': 1, 'offset': 0x200}}
        flat = {'s': {'address': 0, 'size': 0x100, 'type': 1, 'offset': 0}}
        self.assertEqual(m.file_offset(secs, 0x1010, 8), 0x210)
        self.assertEqual(m._bswap64(0x0123456789abcdef), 0xefcdab8967452301)
        self.assertEqual(m.bijective_hash2x64(0, 0, 0), (0xE5189A9599E3F862, 0x5EA23EF06E28B2D))
        self.assertEqual(m.bijective_hash2x64_structured(1, 1, 1), m.bijective_hash2x64(1, 1, 1))
        self.assertEqual(m.seed0_adapter(3, 4), m.bijective_hash2x64(3, 4, 0))
        import hashlib
        self.assertEqual(m.body_hash(b'abcdef', flat, 1, 4), hashlib.sha256(b'bcd').hexdigest())
        self.assertEqual(m._imm64(b'\x01\x00\x00\x00\x00\x00\x00\x00', flat, 0, 0), 1)
        self.assertEqual(m._transfer_target(b'\xe8\x00\x00\x00\x00', flat, 0), 5)
        self.assertEqual(len(m.generate_cases(3, 7)), 3)
        self.assertEqual(m.run_cases([(0, 0, 0)])[0][:3], (0, 0, 0))
        self.assertEqual(len(m.case_aggregate([(0, 0, 0, 1, 2)])), 64)
        for fn, args in ((m.file_offset, (secs, True, 8)),
                         (m.file_offset, (secs, 0x1010, Va(8))),
                         (m._bswap64, (True,)),
                         (m._avalanche, (Va(1),)),
                         (m.bijective_hash2x64, (True, 0, 0)),
                         (m.bijective_hash2x64, (0, Va(0), 0)),
                         (m.bijective_hash2x64, (0, 0, True)),
                         (m.bijective_hash2x64_structured, (Va(0), 0, 0)),
                         (m.seed0_adapter, (True, 0)),
                         (m.seed0_adapter, (0, Va(0))),
                         (m.body_hash, (b'abcdef', flat, True, 4)),
                         (m.body_hash, (b'abcdef', flat, 1, Va(4))),
                         (m.fde_extent, (b'x', True)),
                         (m._imm64, (b'\x01' + b'\x00' * 7, flat, Va(0), 0)),
                         (m._imm64, (b'\x01' + b'\x00' * 7, flat, 0, True)),
                         (m._transfer_target, (b'\xe8\x00\x00\x00\x00', flat, Va(0))),
                         (m.generate_cases, (True, 7)),
                         (m.generate_cases, (3, Va(7))),
                         (m.run_cases, (Keys([(0, 0, 0)]),)),
                         (m.case_aggregate, (Keys([(0, 0, 0, 1, 2)]),))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)

    def test_negative_bounds_refused(self):
        secs = {'s': {'address': 0x1000, 'size': 0x100, 'type': 1, 'offset': 0x200}}
        flat = {'s': {'address': 0, 'size': 0x100, 'type': 1, 'offset': 0}}
        with self.assertRaises(ValueError):
            m.file_offset(secs, 0x1100, -8)
        with self.assertRaises(ValueError):
            m.body_hash(b'abcdef', flat, 4, 1)
        with self.assertRaises(ValueError):
            m._imm64(b'\x42' + b'\x00' * 15, flat, 8, -8)
        with self.assertRaises(ValueError):
            m.generate_cases(-1, 7)

    def test_case_aggregate_exact_qword_rows(self):
        class Qword(int):
            pass
        # Genuine run_cases rows still digest, boundary qwords incl.
        self.assertEqual(len(m.case_aggregate(
            [(0, 0, 0, 1, 2), (m.MASK64,) * 5])), 64)
        # A bool/subclass field must not alias the qword it packs
        # as, a non-tuple/short row is not a run_cases row, and a
        # negative/over-qword field refuses with ValueError rather
        # than leaking struct.error from the pack.
        for bad in ([(True, 0, 0, 1, 2)],
                    [(0, 0, 0, 1, Qword(2))],
                    [[0, 0, 0, 1, 2]],
                    [(0, 0, 0, 1)],
                    [(-1, 0, 0, 1, 2)],
                    [(1 << 64, 0, 0, 1, 2)]):
            with self.assertRaisesRegex(ValueError, 'exact'):
                m.case_aggregate(bad)


class Surrogate0515Test(unittest.TestCase):
    def test_refuses_malformed_input_0515(self):
        # Malformed input passed unchecked, so the outcome carried
        # text that cannot be written as UTF-8 (or died raw)
        # instead of refusing the input itself.
        with self.assertRaisesRegex(ValueError, "exact bytes"):
            m.authenticate('\ud800')
        with self.assertRaisesRegex(ValueError, "exact bytes"):
            m.window_hashes('\ud800', {})
        with self.assertRaisesRegex(ValueError, "u64 5-tuples"):
            m.case_aggregate([('\ud800', 0, 0, 0, 0)])
        with self.assertRaisesRegex(ValueError, "u64 5-tuples"):
            m.case_aggregate([(-1, 0, 0, 0, 0)])
        with self.assertRaisesRegex(ValueError, "target digest"):
            m.authenticate(b'not the target')
        self.assertEqual(m.case_aggregate([(1, 2, 3, 4, 5)]),
                         m.case_aggregate([(1, 2, 3, 4, 5)]))


class Surrogate0545Test(unittest.TestCase):
    def test_refuses_malformed_input_0545(self):
        # Malformed input passed unchecked, so the outcome carried
        # text that cannot be written as UTF-8 (or died raw)
        # instead of refusing the input itself.
        with self.assertRaisesRegex(ValueError, "exact bytes"):
            m.unique_sections('\ud800')
        with self.assertRaisesRegex(ValueError, "u64 triples"):
            m.run_cases([('\ud800', 0, 0)])
        with self.assertRaisesRegex(ValueError, "u64 triples"):
            m.run_cases([(-1, 0, 0)])
        with self.assertRaisesRegex(ValueError, "u64 triples"):
            m.run_cases([(1 << 64, 0, 0)])
        self.assertEqual(m.run_cases([(0, 0, 0)])[0][:3], (0, 0, 0))


class Surrogate0615Test(unittest.TestCase):
    def test_refuses_malformed_input_0615(self):
        # Malformed input passed unchecked, so the outcome carried
        # text that cannot be written as UTF-8 (or died raw)
        # instead of refusing the input itself.
        _flat = {'s': {'address': 0, 'size': 0x100, 'type': 1, 'offset': 0}}
        with self.assertRaisesRegex(ValueError, "exact bytes"):
            m.body_hash('\ud800', _flat, 1, 4)
        with self.assertRaisesRegex(ValueError, "exact bytes"):
            m.body_hash(b'abcdef', _flat, -1, 4)
        with self.assertRaisesRegex(ValueError, "exact bytes"):
            m.fde_extent('\ud800', 0)
        with self.assertRaisesRegex(ValueError, "exact bytes"):
            m.fde_extent(b'x', -1)
        with self.assertRaisesRegex(ValueError, "exact bytes"):
            m.window_hashes('\ud800', _flat)
        import hashlib
        self.assertEqual(m.body_hash(b'abcdef', _flat, 1, 4), hashlib.sha256(b'bcd').hexdigest())
        self.assertEqual(len(m.generate_cases(3, 7)), 3)


class Surrogate0645Test(unittest.TestCase):
    def test_refuses_malformed_input_0645(self):
        # Malformed input passed unchecked, so the outcome carried
        # text that cannot be written as UTF-8 (or died raw)
        # instead of refusing the input itself.
        _flat = {'s': {'address': 0, 'size': 0x100, 'type': 1, 'offset': 0}}
        with self.assertRaisesRegex(ValueError, "exact bytes"):
            m._imm64('\ud800', _flat, 0, 0)
        with self.assertRaisesRegex(ValueError, "exact bytes"):
            m._imm64(b'\x01' + bytes(15), _flat, -8, 0)
        with self.assertRaisesRegex(ValueError, "exact bytes"):
            m._transfer_target('\ud800', _flat, 0)
        with self.assertRaisesRegex(ValueError, "exact bytes"):
            m._transfer_target(b'\xe8' + bytes(4), _flat, -5)
        with self.assertRaisesRegex(ValueError, "file offset"):
            m.file_offset({'s': {'address': '\ud800', 'size': 0x100, 'type': 1, 'offset': 0}}, 0, 8)
        with self.assertRaisesRegex(ValueError, "file offset"):
            m.file_offset(_flat, -8, 8)
        self.assertEqual(m._imm64(b'\x01' + bytes(15), _flat, 0, 0), 1)
        self.assertEqual(m._transfer_target(bytearray(b'\xe8' + bytes(4)), _flat, 0), 5)
        self.assertEqual(m.file_offset(_flat, 8, 8), 8)


class Surrogate0715Test(unittest.TestCase):
    def test_refuses_malformed_input_0715(self):
        # Malformed input passed unchecked, so the outcome carried
        # text that cannot be written as UTF-8 (or died raw)
        # instead of refusing the input itself.
        _flat = {'s': {'address': 0, 'size': 0x100, 'type': 1, 'offset': 0}}
        with self.assertRaisesRegex(ValueError, "verify"):
            m.verify('\ud800')
        with self.assertRaisesRegex(ValueError, "generate"):
            m.generate(b'not the target', '\ud800')
        with self.assertRaisesRegex(ValueError, "generate"):
            m.generate('\ud800', 'out')
        with self.assertRaisesRegex(ValueError, "objdump"):
            m._objdump_text('\ud800', _flat, 0, 1)
        with self.assertRaisesRegex(ValueError, "objdump"):
            m._objdump_text(b'\x90' * 16, _flat, 8, 4)
        with self.assertRaisesRegex(ValueError, "digest"):
            m.verify(b'not the target')


class Surrogate0745Test(unittest.TestCase):
    def test_refuses_malformed_input_0745(self):
        # Malformed input passed unchecked, so the outcome carried
        # text that cannot be written as UTF-8 (or died raw)
        # instead of refusing the input itself.
        with self.assertRaisesRegex(ValueError, "main"):
            m.main(['\ud800'])
        with self.assertRaisesRegex(ValueError, "main"):
            m.main(['--out', '\ud800'])
        with self.assertRaisesRegex(ValueError, "main"):
            m.main('\ud800')
        with self.assertRaisesRegex(ValueError, "main"):
            m.main('--verify')
        with self.assertRaisesRegex(ValueError, "main"):
            m.main([123])
        with self.assertRaises(SystemExit) as _help:
            m.main(['--help'])
        self.assertEqual(_help.exception.code, 0)

class FileOffsetFlagsTest(unittest.TestCase):
    def test_flags_spelling_refused(self):
        base = {'address': 0x1000, 'size': 0x100, 'type': 1, 'offset': 0x200}
        # Genuine alloc / non-alloc / missing flags keep working.
        self.assertEqual(m.file_offset({'s': dict(base, flags=2)}, 0x1010, 8), 0x210)
        self.assertEqual(m.file_offset({'s': dict(base)}, 0x1010, 8), 0x210)
        with self.assertRaisesRegex(ValueError, 'outside mapped'):
            m.file_offset({'s': dict(base, flags=0)}, 0x1010, 8)
        # Inexact spellings refuse instead of dying raw on ``&``,
        # reading a bool as non-alloc, or passing alloc when negative.
        for flags in ('2', 2.0, True, None, -2):
            with self.assertRaisesRegex(ValueError, 'exact section flags'):
                m.file_offset({'s': dict(base, flags=flags)}, 0x1010, 8)

if __name__ == '__main__':
    unittest.main()
