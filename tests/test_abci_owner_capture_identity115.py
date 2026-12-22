import hashlib
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import abci_owner_capture_identity115 as subject
from elf_index import sections


class OwnerCaptureIdentityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = subject.TARGET.read_bytes()
        cls.secs = sections(cls.data)

    def mutate_va(self, va, replacement):
        offset, _ = subject.file_bytes(self.secs, self.data, va, len(replacement))
        changed = bytearray(self.data)
        changed[offset:offset + len(replacement)] = replacement
        return bytes(changed)

    def test_distinct_allocation_origins_and_task_capture_slots(self):
        report = subject.analyze(self.data)
        self.assertEqual(report['owner_origins']['root_apply_owner']['parent_slot'], '0x840')
        self.assertEqual(report['owner_origins']['result_write_owner']['parent_slot'], '0xae8')
        self.assertIn('separate origins', report['conclusion'])
        self.assertEqual(report['allocator']['relative_relocation_addend'], '0x6355830')
        self.assertEqual(report['constructor_call']['relative_relocation_addend'], '0x5a6cbc0')
        self.assertEqual(len(report['anchors']), 35)

    def test_rejects_wrong_target_digest(self):
        changed = bytearray(self.data)
        changed[0] ^= 1
        with self.assertRaisesRegex(ValueError, 'SHA-256'):
            subject.analyze(bytes(changed))

    def test_instruction_mutations_fail_after_repinning_digest(self):
        for va, replacement in (
            (0x2CB865D, bytes.fromhex('bff1060000')),
            (0x2CB868D, bytes.fromhex('4c89bbe90a0000')),
            (0x5A6CE1C, bytes.fromhex('4889842429010000')),
        ):
            with self.subTest(va=hex(va)):
                changed = self.mutate_va(va, replacement)
                digest = hashlib.sha256(changed).hexdigest()
                with mock.patch.object(subject, 'SHA', digest):
                    with self.assertRaisesRegex(ValueError, 'anchor bytes changed'):
                        subject.analyze(changed)

    def test_rejects_changed_reused_projection_context(self):
        path = ROOT / 'research/work-items/RE-017-abci-compact-root-115/parent_projection.tsv'
        original = path.read_text(encoding='utf-8')
        with mock.patch.object(Path, 'read_text', return_value=original.replace('0x840', '0x848')):
            with self.assertRaisesRegex(ValueError, 'projection changed'):
                subject.analyze(self.data)


class ExactFileBytesTest(unittest.TestCase):
    def test_file_bytes_requires_exact_inputs(self):
        class FakeInt(int):
            pass
        secs = [{'type': 1, 'address': 0, 'size': 8, 'offset': 0}]
        data = bytes(range(16))
        for args in [(secs, bytearray(data), 1, 3), (secs, data, 1.0, 3),
                     (secs, data, True, 3), (secs, data, FakeInt(1), 3),
                     (secs, data, 1, 3.0), (secs, data, 1, FakeInt(3))]:
            with self.assertRaises(ValueError):
                subject.file_bytes(*args)
        self.assertEqual(subject.file_bytes(secs, data, 1, 3), (1, bytes([1, 2, 3])))



class ExactFileBytesBoundsTest(unittest.TestCase):

    def _sec(self, name='.text', typ=1, flags=6, addr=0x1000, off=0, size=0x100):
        return {'name': name, 'type': typ, 'flags': flags,
                'address': addr, 'offset': off, 'size': size}

    def test_file_bytes_bounds_and_rows(self):
        data = bytes(range(256)) * 2
        secs = [self._sec()]
        self.assertEqual(subject.file_bytes(secs, data, 0x1004, 4), (4, data[4:8]))
        for rows, va, size in (
                (secs, 0x1010, -4), (secs, 0x1010, 0), (secs, -1, 4),
                ([self._sec(typ='1')], 0x1000, 4),
                ([self._sec(off=-4)], 0x1000, 4),
                ([self._sec(off=0x100, size=0x400)], 0x1000, 0x200),
                ([{'name': '.text'}], 0x1000, 4)):
            with self.assertRaises(ValueError):
                subject.file_bytes(rows, data, va, size)
        with self.assertRaises(ValueError):
            subject.require(1, 'truthy conditions do not credit a check')
        with self.assertRaises(ValueError):
            subject.analyze(bytearray(data))

if __name__ == '__main__':
    unittest.main()


class SectionExactStoredFieldsTest(unittest.TestCase):
    def test_respelled_fields_refuse(self):
        # A str-subclass key hash-equal to a field name supplied
        # that field through dict lookup. Exact stored keys
        # behave the same.
        class Resp(str):
            pass

        def respell(record, field):
            record = dict(record)
            record[Resp(field)] = record.pop(field)
            return record

        good = {'name': '.text', 'type': 1, 'flags': 2,
                'address': 0x1000, 'offset': 0x40, 'size': 0x100}
        self.assertEqual(subject.file_bytes([good], bytes(512), 0x1010, 4)[0], 0x50)
        for field in ('name', 'type', 'flags', 'address', 'offset', 'size'):
            with self.subTest(field=field), self.assertRaises(ValueError):
                subject.file_bytes([respell(good, field)], bytes(512), 0x1010, 4)


class SectionNativeWidthTest(unittest.TestCase):
    def test_section_fields_refuse_beyond_elf64_width(self):
        # sh_type is a dword; sh_flags/sh_addr/sh_offset/sh_size
        # are qwords. Wider values cannot come from the node #115
        # section table, yet previously satisfied every range
        # check in file_bytes and returned bytes.
        data = bytes(range(256)) * 2

        def sec(**kw):
            row = {'name': '.text', 'type': 1, 'flags': 6,
                   'address': 0x1000, 'offset': 0, 'size': 0x100}
            row.update(kw)
            return row

        self.assertEqual(
            subject.file_bytes([sec()], data, 0x1004, 4),
            (4, data[4:8]))
        # Largest representable field values still behave the same.
        self.assertEqual(
            subject.file_bytes(
                [sec(type=0xFFFFFFFF, flags=(1 << 64) - 1,
                     size=(1 << 64) - 1)], data, 0x1004, 4)[0], 4)
        for rows, va in (
                ([sec(type=(1 << 32) + 1)], 0x1004),
                ([sec(flags=1 << 64)], 0x1004),
                ([sec(size=(1 << 64) + 0x100)], 0x1004),
                ([sec(offset=1 << 64)], 0x1004),
                ([sec(address=1 << 64)], 1 << 64)):
            with self.subTest(rows=rows, va=va), \
                    self.assertRaises(ValueError):
                subject.file_bytes(rows, data, va, 4)
