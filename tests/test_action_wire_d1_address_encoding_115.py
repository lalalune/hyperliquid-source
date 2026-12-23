import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import action_wire_d1_address_encoding_115 as subject
from elf_index import sections


class D1AddressEncodingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original = subject.TARGET.read_bytes()

    def test_records_reproduce(self):
        expected = json.loads((ROOT / 'research/work-items/RE-005-node115-d1-address-encoding-bridge/records.json')
                              .read_text(encoding='utf-8'))
        self.assertEqual(subject.extract(self.original), expected)

    def test_wrong_target_identity_rejects(self):
        changed = bytearray(self.original)
        changed[-1] ^= 1
        with self.assertRaisesRegex(ValueError, 'target size/SHA-256 mismatch'):
            subject.extract(bytes(changed))

    def test_serializer_field_call_corruption_rejects(self):
        changed = bytearray(self.original)
        changed[0x240f20b - 0x1000] ^= 1
        with self.assertRaisesRegex(ValueError, 'instruction witness mismatch at 0x240f20b'):
            subject.extract(bytes(changed), expected_digest=None)

    def test_serializer_variant_pointer_adjustment_corruption_rejects(self):
        changed = bytearray(self.original)
        changed[0x2bced39 - 0x1000] ^= 1
        with self.assertRaisesRegex(ValueError, 'instruction witness mismatch at 0x2bced39'):
            subject.extract(bytes(changed), expected_digest=None)

    def test_serializer_variant_call_corruption_rejects(self):
        changed = bytearray(self.original)
        changed[0x2bced9e - 0x1000] ^= 1
        with self.assertRaisesRegex(ValueError, 'instruction witness mismatch at 0x2bced9e'):
            subject.extract(bytes(changed), expected_digest=None)

    def test_method_variant_pointer_adjustment_corruption_rejects(self):
        changed = bytearray(self.original)
        changed[0x36c3696 - 0x1000] ^= 1
        with self.assertRaisesRegex(ValueError, 'instruction witness mismatch at 0x36c3696'):
            subject.extract(bytes(changed), expected_digest=None)

    def test_enum_variant_literal_corruption_rejects(self):
        changed = bytearray(self.original)
        rodata = next(s for s in sections(bytes(changed)) if s['name'] == '.rodata')
        offset = rodata['offset'] + 0x5f174d - rodata['address']
        changed[offset] ^= 1
        with self.assertRaisesRegex(ValueError, 'rodata witness mismatch at 0x5f174d'):
            subject.extract(bytes(changed), expected_digest=None)

    def test_method_callback_output_handoff_corruption_rejects(self):
        changed = bytearray(self.original)
        changed[0x442d194 - 0x1000] ^= 1
        with self.assertRaisesRegex(ValueError, 'instruction witness mismatch at 0x442d194'):
            subject.extract(bytes(changed), expected_digest=None)

    def test_typed_data_callback_reuse_corruption_rejects(self):
        changed = bytearray(self.original)
        changed[0x44289ca - 0x1000] ^= 1
        with self.assertRaisesRegex(ValueError, 'instruction witness mismatch at 0x44289b2'):
            subject.extract(bytes(changed), expected_digest=None)

    def test_typed_data_hash_handoff_corruption_rejects(self):
        changed = bytearray(self.original)
        changed[0x44340ef - 0x1000] ^= 1
        with self.assertRaisesRegex(ValueError, 'instruction witness mismatch at 0x44340ef'):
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
        sec = {'name': '.text', 'address': 0x1000, 'size': 16, 'offset': 4}
        data = bytes(range(32))
        self.assertIsNone(subject.require(True, 'ok'))
        self.assertEqual(subject.read_at(data, sec, 0x1002, 3), bytes([6, 7, 8]))
        for fn, args, kw in ((subject.require, (1, 'ok'), {}),
                         (subject.require, (True, Text('ok')), {}),
                         (subject.read_at, (Blob(data), sec, 0x1002, 3), {}),
                         (subject.read_at, (bytearray(data), sec, 0x1002, 3), {}),
                         (subject.read_at, (data, Map(sec), 0x1002, 3), {}),
                         (subject.read_at, (data, sec, Va(0x1002), 3), {}),
                         (subject.read_at, (data, sec, 0x1002, True), {}),
                         (subject.read_at, (data, sec, 0x1002, -3), {}),
                         (subject.read_at, (data, sec, -1, 3), {}),
                         (subject.read_at, (data, {**sec, 'address': True}, 0x1002, 3), {}),
                         (subject.read_at, (data, {**sec, 'size': Va(16)}, 0x1002, 3), {}),
                         (subject.read_at, (data, {**sec, 'offset': -4}, 0x1002, 3), {}),
                         (subject.read_at, (data, {'name': '.text'}, 0x1002, 3), {}),
                         (subject.extract, (Blob(b'x'),), {}),
                         (subject.extract, (bytearray(b'x'),), {}),
                         (subject.extract, (b'x',), {'expected_digest': Text('a' * 64)})):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args, **kw)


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

        good = {'name': '.text', 'address': 0x1000, 'size': 16, 'offset': 4}
        self.assertEqual(subject.read_at(bytes(range(32)), good, 0x1002, 3),
                         bytes([6, 7, 8]))
        for field in ('name', 'address', 'size', 'offset'):
            with self.subTest(field=field), self.assertRaises(ValueError):
                subject.read_at(bytes(range(32)), respell(good, field), 0x1002, 3)



class PinnedConstants2345Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original = subject.TARGET.read_bytes()

    def test_tampered_pinned_constants_refused_2345(self):
        # TARGET_SIZE=0 spelled the size check against a
        # zero-length target; TARGET_SHA256 rebound left
        # extract verifying the bound default while the
        # recorded digest spelled zeros; EXPECTED_FDES/
        # TEXT_WITNESSES/RODATA_WITNESSES={} verified no
        # FDE or witness; EIP712_TYPE='' spelled the schema
        # check empty.
        saved = {name: getattr(subject, name) for name in (
            'TARGET_SIZE', 'TARGET_SHA256', 'EXPECTED_FDES',
            'TEXT_WITNESSES', 'RODATA_WITNESSES', 'EIP712_TYPE')}
        try:
            for field, bad in (('TARGET_SIZE', 0),
                               ('TARGET_SHA256', '0' * 64),
                               ('EXPECTED_FDES', {}),
                               ('TEXT_WITNESSES', {}),
                               ('RODATA_WITNESSES', {}),
                               ('EIP712_TYPE', '')):
                setattr(subject, field, bad)
                try:
                    with self.assertRaisesRegex(
                            ValueError, 'not the pinned value'):
                        subject.extract(self.original)
                finally:
                    setattr(subject, field, saved[field])
        finally:
            for name, value in saved.items():
                setattr(subject, name, value)
        got = subject.extract(self.original)
        self.assertEqual(got['target']['size'], 105896032)
        self.assertEqual(len(got['fdes']), 6)
        self.assertEqual(len(got['instruction_witnesses']), 16)
        self.assertEqual(len(got['literal_witnesses']), 2)
        self.assertIn('string address_encoding',
                      got['typed_data_schema'])

if __name__ == '__main__':
    unittest.main()
