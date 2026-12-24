"""Controls for the node #115 RocksDB CRC32C extend reconstruction."""
import hashlib
import tempfile
from pathlib import Path
import unittest

from tools import crc32c_extend115 as m


class Crc32cExtendTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = bytearray(m.TARGET.read_bytes())
        cls.checked = m.verify(bytes(cls.data))
        cls.tables = cls.checked['tables']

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

    def test_tables_match_generated_polynomial(self):
        self.assertEqual(self.tables, m.generated_tables())

    def test_check_value_123456789(self):
        self.assertEqual(m.crc32c_extend(0, b'123456789', self.tables),
                         0xE3069283)
        self.assertEqual(m.crc32c_bitwise(0, b'123456789'), 0xE3069283)

    def test_crc_data_and_tables_must_be_exact_native_shapes(self):
        # crc is a u32 in edi and table entries are dwords: wide or
        # negative spellings read at dword width, but bool, int
        # subclasses, non-bytes data, and malformed tables refuse.
        self.assertEqual(
            m.crc32c_extend(1 << 32, b'\x00', self.tables),
            m.crc32c_extend(0, b'\x00', self.tables))
        self.assertEqual(
            m.crc32c_extend(-1, b'\x00', self.tables),
            m.crc32c_extend(0xFFFFFFFF, b'\x00', self.tables))
        wide = dict(self.tables)
        wide['T0'] = [entry + (1 << 32) for entry in self.tables['T0']]
        self.assertEqual(m.crc32c_extend(0, b'\x00' * 4, wide),
                         m.crc32c_extend(0, b'\x00' * 4, self.tables))

        class LyingCrc(int):
            def __xor__(self, other):
                return 0x12345678

        class LyingBytes(bytes):
            pass

        class LyingTables(dict):
            pass

        short = dict(self.tables)
        short['T0'] = self.tables['T0'][:255]
        bool_entry = dict(self.tables)
        bool_entry['T0'] = [True] + self.tables['T0'][1:]
        for crc, data, tables in [
                (True, b'123456789', self.tables),
                (LyingCrc(0), b'123456789', self.tables),
                (0, [0x100 + 65], self.tables),
                (0, 'A', self.tables),
                (0, LyingBytes(b'123456789'), self.tables),
                (0, b'123456789', LyingTables(self.tables)),
                (0, b'123456789', short),
                (0, b'123456789', bool_entry)]:
            with self.assertRaises(ValueError):
                m.crc32c_extend(crc, data, tables)
        with self.assertRaises(ValueError):
            m.crc32c_bitwise(True, b'123456789')

    def test_empty_input_is_identity(self):
        for crc in (0, 1, 0xFFFFFFFF, 0x12345678):
            self.assertEqual(m.crc32c_extend(crc, b'', self.tables), crc)

    def test_model_matches_bitwise_on_all_cases(self):
        cases = m.generate_cases()
        self.assertEqual(len(cases), m.CASE_COUNT)
        rows = m.run_cases(cases, self.tables)
        self.assertEqual(len(rows), m.CASE_COUNT)
        self.assertEqual(
            m.case_aggregate(rows),
            'de9525c96f5014be9c0e97933f500f4d52a465d54a02bae7b17eeb93cefd0548')

    def test_windows_reject_corruption(self):
        for label, start, end in m.WINDOWS:
            with self.subTest(window=label):
                self.alter(start, end - start, m.verify)

    def test_tables_reject_corruption(self):
        for name, va in m.TABLES:
            with self.subTest(table=name):
                self.alter(va, 1024, m.verify)

    def test_regenerated_packet_matches_committed(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / 'packet'
            m.generate(bytes(self.data), dest)
            for name in ('tables.tsv', 'windows.tsv', 'cases.tsv',
                         'result.json', 'records.json'):
                committed = (m.PACKET / name).read_bytes()
                fresh = (dest / name).read_bytes()
                self.assertEqual(fresh, committed, name)



def _pinned_constants_refused_1315():
    # POLY rebound generated another CRC, TABLES/WINDOWS rebound
    # attested other table addresses and code windows, extents rebound
    # moved the extend/initializer bodies, DIGEST rebound moved the
    # identity; any name deleted crashed raw or passed unchecked.
    from tools import crc32c_extend115 as mod
    names = ('DIGEST', 'POLY', 'FUNCTION_START', 'FUNCTION_END',
             'INITIALIZER_START', 'INITIALIZER_END', 'FNPTR_SLOT',
             'CASE_COUNT', 'CASE_SEED', 'TABLES', 'WINDOWS',
             'BOUNDARY_LENGTHS')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.crc32c_bitwise(0, b'123456789')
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
        mod.TABLES = ()
        try:
            refused()
        finally:
            mod.TABLES = saved['TABLES']
        del mod.POLY
        try:
            refused()
        finally:
            mod.POLY = saved['POLY']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.crc32c_bitwise(0, b'123456789') == 0xE3069283
    assert mod.crc32c_bitwise(0, b'') == 0
    assert len(mod.generated_tables()['T0']) == 256
    assert mod.crc32c_extend(0, b'123456789',
                               mod.generated_tables()) == 0xE3069283
    assert mod.POLY == 0x82F63B78


class PinnedConstantsRefused1315(unittest.TestCase):
    def test_pinned_constants_refused_1315(self):
        _pinned_constants_refused_1315()

if __name__ == '__main__':
    unittest.main()
