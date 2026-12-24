import sys
import unittest
from pathlib import Path
import struct
import json

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
import evm_json_bytes_writer_115 as subject


class EvmJsonBytesWriterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original = subject.TARGET.read_bytes()

    def test_records_reproduce(self):
        expected = (ROOT / 'research/work-items/evm-json-bytes-writer-115/records.json')
        self.assertEqual(subject.extract(self.original), json.loads(expected.read_text()))

    def test_wrong_target_identity_rejects(self):
        changed = bytearray(self.original)
        changed[-1] ^= 1
        with self.assertRaisesRegex(ValueError, 'target size/SHA-256 mismatch'):
            subject.extract(bytes(changed))

    def test_writer_quote_path_corruption_rejects(self):
        changed = bytearray(self.original)
        changed[0x25ce838 - 0x1000] ^= 1
        with self.assertRaisesRegex(ValueError, 'instruction witness mismatch at 0x25ce838'):
            subject.extract(bytes(changed), expected_digest=None)

    def test_hex_digit_table_corruption_rejects(self):
        changed = bytearray(self.original)
        rodata = next(s for s in sections(bytes(changed)) if s['name'] == '.rodata')
        offset = rodata['offset'] + 0x455d40 - rodata['address']
        changed[offset + 10] ^= 1
        with self.assertRaisesRegex(ValueError, 'rodata witness mismatch at 0x455d40'):
            subject.extract(bytes(changed), expected_digest=None)

    def test_configuration_relocation_corruption_rejects(self):
        changed = bytearray(self.original)
        rela = next(s for s in sections(bytes(changed)) if s['name'] == '.rela.dyn')
        for pos in range(rela['offset'], rela['offset'] + rela['size'], 24):
            slot = struct.unpack_from('<Q', changed, pos)[0]
            if slot == 0x64dfa60:
                changed[pos + 16] ^= 1
                break
        else:
            self.fail('configuration relocation not found')
        with self.assertRaisesRegex(ValueError, 'relocation target mismatch'):
            subject.extract(bytes(changed), expected_digest=None)



class ExactTypeControls(unittest.TestCase):
    def test_exact_operands(self):
        class Va(int):
            pass
        class Keys(list):
            pass
        class Text(str):
            pass
        class Got(tuple):
            pass
        class Map(dict):
            pass
        class Blob(bytes):
            pass
        class Real(float):
            pass
        class Frozen(frozenset):
            pass
        _sec = {'address': 0, 'size': 10, 'offset': 0, 'name': 'x'}
        self.assertIsNone(subject.require(True, 'x'))
        with self.assertRaisesRegex(ValueError, 'boom'):
            subject.require(False, 'boom')
        self.assertEqual(subject.read_at(b'0123456789', _sec, 0, 2), b'01')
        for fn, args, kw in ((subject.require, (1, 'x'), {}),
                         (subject.require, (True, Text('x')), {}),
                         (subject.read_at, (Blob(b'0123456789'), _sec, 0, 2), {}),
                         (subject.read_at, (bytearray(b'0123456789'), _sec, 0, 2), {}),
                         (subject.read_at, (b'0123456789', Map(_sec), 0, 2), {}),
                         (subject.read_at, (b'0123456789', _sec, Va(0), 2), {}),
                         (subject.read_at, (b'0123456789', _sec, 0, True), {}),
                         (subject.relocation_targets, (Blob(b'x'), []), {}),
                         (subject.relocation_targets, (b'x', Keys([])), {}),
                         (subject.extract, (Blob(b'x'),), {}),
                         (subject.extract, (b'x',), {'expected_digest': Text('y')})):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args, **kw)

    def test_exact_section_fields_and_spans(self):
        # Inner section fields were unchecked: bool/float fields
        # aliased through the span comparisons, a negative size
        # returned an empty slice, and a negative offset read
        # through Python negative indexing instead of the file span.
        class Va(int):
            pass
        bad_sections = [
            {'address': True, 'size': 10, 'offset': 0, 'name': 'x'},
            {'address': 0, 'size': 10.0, 'offset': 0, 'name': 'x'},
            {'address': 0, 'size': 10, 'offset': False, 'name': 'x'},
            {'address': 0, 'size': 10, 'offset': Va(0), 'name': 'x'},
            {'address': 0, 'size': 10, 'offset': -5, 'name': 'x'},
            {'address': -1, 'size': 10, 'offset': 0, 'name': 'x'},
            {'address': 0, 'size': -1, 'offset': 0, 'name': 'x'},
            {'address': 0, 'size': 10, 'offset': 0, 'name': b'x'},
            {'size': 10, 'offset': 0, 'name': 'x'},
        ]
        for section in bad_sections:
            with self.assertRaisesRegex(ValueError, 'exact'):
                subject.read_at(b'0123456789', section, 0, 2)
        good = {'address': 0, 'size': 10, 'offset': 0, 'name': 'x'}
        for va, size in ((-1, 2), (5, -1), (0, -10)):
            with self.assertRaisesRegex(ValueError, 'exact'):
                subject.read_at(b'0123456789', good, va, size)
        self.assertEqual(subject.read_at(b'0123456789', good, 0, 2), b'01')
        self.assertEqual(subject.read_at(b'0123456789', good, 10, 0), b'')

    def test_exact_relocation_section_fields(self):
        # A float section type aliased SHT_RELA (4.0 == 4), float
        # size/offset crashed raw in range(), and an out-of-file
        # .rela.dyn span crashed raw in struct.unpack_from.
        base = {'name': '.rela.dyn', 'type': 4, 'address': 0,
                'size': 0, 'offset': 0}
        for bad in (dict(base, type=4.0), dict(base, type=True),
                    dict(base, size=24.0), dict(base, offset=-24, size=24),
                    dict(base, offset=8, size=24), ['not-a-dict']):
            with self.assertRaises(ValueError):
                subject.relocation_targets(b'x' * 8, [bad])


class SectionExactStoredFieldsTest(unittest.TestCase):
    def test_respelled_section_fields_refuse(self):
        # A str-subclass key hash-equal to a section field name
        # supplied that field through dict lookup. Exact stored
        # keys behave the same.
        class Resp(str):
            pass

        def respell(record, field):
            record = dict(record)
            record[Resp(field)] = record.pop(field)
            return record

        good = {'address': 0, 'size': 10, 'offset': 0, 'name': 'x'}
        self.assertEqual(subject.read_at(b'0123456789', good, 0, 2), b'01')
        for field in ('name', 'address', 'size', 'offset'):
            with self.subTest(field=field), self.assertRaises(ValueError):
                subject.read_at(b'0123456789', respell(good, field), 0, 2)
        base = {'name': '.rela.dyn', 'type': 4, 'address': 0,
                'size': 0, 'offset': 0}
        with self.assertRaisesRegex(ValueError, 'exact field'):
            subject.relocation_targets(b'x' * 8, [respell(base, 'type')])



class Surrogate1345Test(unittest.TestCase):
    def test_refuses_malformed_input_1345(self):
        # Malformed input passed unchecked, so the outcome carried
        # text that cannot be written as UTF-8 (or died raw)
        # instead of refusing the input itself.
        with self.assertRaisesRegex(ValueError, "main"):
            subject.main(['\ud800'])
        with self.assertRaisesRegex(ValueError, "main"):
            subject.main(['--out', '\ud800'])
        with self.assertRaisesRegex(ValueError, "main"):
            subject.main(['--out', ''])
        with self.assertRaisesRegex(ValueError, "main"):
            subject.main('--out')
        with self.assertRaises(SystemExit) as _help:
            subject.main(['--help'])
        self.assertEqual(_help.exception.code, 0)
        with self.assertRaisesRegex(ValueError, "main"):
            subject.main(['--out', 'out', '--binary', '\ud800'])

def _pinned_constants_refused_1015():
    # TARGET_SIZE/TARGET_SHA256 rebound moved the binary identity gate,
    # EXPECTED_FDES rebound accepted other unwind extents, witness
    # tables rebound checked substituted instruction bytes and digit
    # table (or nothing), SLOT_TARGETS rebound accepted substituted
    # relocation addends; any name deleted crashed raw. The names could
    # be rebound or deleted unchecked.
    import evm_json_bytes_writer_115 as mod
    names = ('TARGET_SIZE', 'TARGET_SHA256', 'EXPECTED_FDES',
             'TEXT_WITNESSES', 'RODATA_WITNESSES', 'SLOT_TARGETS')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.extract(b'')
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
        mod.RODATA_WITNESSES = {}
        try:
            refused()
        finally:
            mod.RODATA_WITNESSES = saved['RODATA_WITNESSES']
        del mod.TEXT_WITNESSES
        try:
            refused()
        finally:
            mod.TEXT_WITNESSES = saved['TEXT_WITNESSES']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    _sec = {'address': 0, 'size': 10, 'offset': 0, 'name': 'x'}
    assert mod.read_at(b'0123456789', _sec, 0, 2) == b'01'
    assert mod.TARGET_SIZE == 105896032
    assert mod.EXPECTED_FDES[0x25ce7e0] == 0x25ce8cb
    assert mod.RODATA_WITNESSES == {0x455d40: b'0123456789abcdef'}
    assert mod.SLOT_TARGETS[0x64dfa60] == 0x6500098


class PinnedConstantsRefused1015(unittest.TestCase):
    def test_pinned_constants_refused_1015(self):
        _pinned_constants_refused_1015()

if __name__ == '__main__':
    unittest.main()
