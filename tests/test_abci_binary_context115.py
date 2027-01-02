import hashlib
import io
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest import mock

from tools import abci_binary_context115 as subject


class ExactBinaryContextTest(unittest.TestCase):
    def test_exact_locus_ctx_key(self):
        class FakeBytes(bytes):
            pass
        with mock.patch.object(subject, 'bytes_at', return_value=0), \
                mock.patch.object(
                    subject, 'read_va',
                    return_value=(struct.pack('<i', 0x2fbbda6 - 0x654dfc), 0)):
            self.assertEqual(
                subject.classify_locus_ctx(b'', [], b'ctx'), 0)
            for bad_key in (bytearray(b'ctx'), memoryview(b'ctx'),
                            FakeBytes(b'ctx'), [0x63, 0x74, 0x78]):
                with self.assertRaises(ValueError):
                    subject.classify_locus_ctx(b'', [], bad_key)

    def test_selector_requires_exact_int_bounds(self):
        class FakeInt(int):
            pass
        image = bytearray(0x100)
        struct.pack_into('<i', image, 12, 0x10)
        image[0x10:0x19] = b'\xb1\x02\x88\x48\x01\xc6\x00\x09\xc3'
        secs = [{'name': '.text', 'type': 1, 'flags': 6,
                 'address': 0x1000, 'offset': 0, 'size': 0x100}]
        args = [bytes(image), secs, 0x1000, 0x1100, 0x1000, 3, 14, 13]
        self.assertEqual(subject.selector(*args, b'height'), 2)
        self.assertEqual(subject.selector(*args, b'he'), 13)
        for index in range(2, 8):
            bad = list(args)
            bad[index] = FakeInt(bad[index])
            with self.subTest(index=index):
                with self.assertRaisesRegex(ValueError, 'exact ints'):
                    subject.selector(*bad, b'height')
        for index, value in ((5, True), (6, True), (7, True),
                             (5, -1), (6, -1), (7, -1),
                             (2, -1), (4, 1 << 64)):
            bad = list(args)
            bad[index] = value
            with self.subTest(index=index, value=value):
                with self.assertRaises(ValueError):
                    subject.selector(*bad, b'he')


class BinaryContextTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = subject.TARGET.read_bytes()
        subject.authenticate(cls.image)
        cls.secs = subject.sections(cls.image)

    @classmethod
    def patched(cls, va, replacement):
        _, off = subject.read_va(cls.image, cls.secs, va, len(replacement))
        image = bytearray(cls.image)
        image[off:off + len(replacement)] = replacement
        # read_va/authenticate require exact bytes: returning the
        # bytearray made every corruption control fail on the type
        # guard instead of the patched instruction/record check.
        return bytes(image)

    def test_real_digest_and_wrong_digest(self):
        self.assertEqual(subject.authenticate(self.image), subject.DIGEST)
        with self.assertRaisesRegex(ValueError, 'SHA-256'):
            subject.authenticate(b'not the target')
        with self.assertRaisesRegex(ValueError, 'SHA-256'):
            subject.build(b'not the target')

    def test_authenticate_requires_exact_data_and_expected(self):
        class FakeBytes(bytes):
            pass
        class FakeStr(str):
            def __eq__(self, other):
                return True
        digest = hashlib.sha256(b'abc').hexdigest()
        self.assertEqual(subject.authenticate(b'abc', digest), digest)
        for bad in (bytearray(b'abc'), FakeBytes(b'abc'), memoryview(b'abc')):
            with self.subTest(data=type(bad).__name__):
                with self.assertRaises(ValueError):
                    subject.authenticate(bad, digest)
        with self.assertRaises(ValueError):
            subject.authenticate(b'not the target', FakeStr('0' * 64))
        with self.assertRaises(ValueError):
            subject.authenticate(b'abc', '0' * 64)

    def test_digest_failure_creates_no_output(self):
        with tempfile.TemporaryDirectory() as parent:
            target = Path(parent) / 'bad'
            target.write_bytes(b'bad')
            out = Path(parent) / 'uncreated'
            with mock.patch.object(subject, 'TARGET', target), \
                    mock.patch.object(sys, 'argv', ['extractor', '--out', str(out)]):
                with self.assertRaisesRegex(ValueError, 'SHA-256'):
                    subject.main()
            self.assertFalse(out.exists())

    def test_name_aliases_and_all_selected_fields(self):
        names = ('initial_height', 'hardfork_height', 'hardfork', 'height',
                 'tx_index', 'round', 'consensus_round', 'time', 'prev_time',
                 'next_oid', 'next_lid', 'next_twap_id', 'system_nonce',
                 'use_system_nonce', 'mac')
        expected = (0, 0, 1, 2, 3, 4, 4, 5, 6, 7, 8, 9, 10, 11, 12)
        for name, result in zip(names, expected):
            with self.subTest(name=name):
                key = name.encode('ascii')
                self.assertEqual(subject.classify_context(self.image, self.secs, key), result)
                changed = bytes([key[0] ^ 1]) + key[1:]
                self.assertNotEqual(subject.classify_context(self.image, self.secs, changed), result)

    def test_unknown_empty_and_truncated_names(self):
        for key in (b'', b'heigh', b'heightx', b'HEIGHT', b'hardfork_heigh', b'\x00' * 6):
            with self.subTest(key=key):
                self.assertEqual(subject.classify_context(self.image, self.secs, key), 13)
        self.assertEqual(subject.classify_exchange(self.image, self.secs, b'locus'), 0)
        for key in (b'locu', b'locusx', b'Locus', b'locut', b''):
            self.assertNotEqual(subject.classify_exchange(self.image, self.secs, key), 0)

    def test_selected_locus_key_arm(self):
        self.assertEqual(subject.classify_locus_ctx(self.image, self.secs, b'ctx'), 0)
        self.assertEqual(subject.classify_locus_ctx(self.image, self.secs, b'ctr'), 10)
        self.assertEqual(subject.classify_locus_ctx(self.image, self.secs, b'ctz'), 16)
        self.assertIsNone(subject.classify_locus_ctx(self.image, self.secs, b'Ctx'))
        self.assertIsNone(subject.classify_locus_ctx(self.image, self.secs, b'ctxx'))
        for value in range(256):
            if value != ord('x'):
                self.assertNotEqual(subject.classify_locus_ctx(self.image, self.secs,
                                                               b'ct' + bytes([value])), 0)

    def test_real_dispatch_targets(self):
        rows, table = subject.table_rows(self.image, self.secs)
        self.assertEqual(len(rows), 209)
        self.assertEqual(table[('exchange_field_index', 0)], 0x2fd78c1)
        self.assertEqual(table[('locus_field_index', 0)], 0x332c7e9)
        self.assertEqual(table[('context_field_index', 0)], 0x30d219a)
        self.assertEqual(table[('context_field_index', 2)], 0x30d23a6)
        self.assertEqual(table[('context_field_index', 13)], 0x30d20b1)

    def test_transfer_requires_exact_str_kind(self):
        class FakeStr(str):
            pass
        image = bytearray(0x40)
        image[0:5] = b'\xe8\x00\x00\x00\x00'
        secs = [{'name': '.text', 'type': 1, 'flags': 6,
                 'address': 0x1000, 'offset': 0, 'size': 0x40}]
        target, raw, off = subject.transfer(bytes(image), secs, 0x1000, 'call')
        self.assertEqual((target, raw, off), (0x1005, b'\xe8\x00\x00\x00\x00', 0))
        for bad in (FakeStr('call'), b'call'):
            with self.subTest(kind=type(bad).__name__):
                with self.assertRaises(ValueError):
                    subject.transfer(bytes(image), secs, 0x1000, bad)
        with self.assertRaises(ValueError):
            subject.transfer(bytes(image), secs, 0x1000, 'bogus')

    def test_thirteen_field_guards_and_boundary_controls(self):
        _, table = subject.table_rows(self.image, self.secs)
        rows = subject.field_rows(self.image, self.secs, table)
        self.assertEqual(len(rows), 13)
        self.assertEqual(rows[0][1], 'initial_height|hardfork_height')
        self.assertEqual(rows[2][2], '0x30d23a6')
        self.assertEqual(rows[2][7], '0x30d3aa4')
        self.assertEqual(rows[2][11], '0x64e2580')
        self.assertEqual(rows[12][11], '0x64dfeb0')
        changed = self.patched(0x30d253a, b'\x90')
        with self.assertRaisesRegex(ValueError, 'instruction bytes differ'):
            subject.field_rows(changed, self.secs, table)
        changed = self.patched(0x30d24a7 + 2, b'\x00\x00\x00\x00')
        with self.assertRaisesRegex(ValueError, 'duplicate branch differs'):
            subject.field_rows(changed, self.secs, table)
        changed = self.patched(0x30d24a7 + 1, b'\x85')
        with self.assertRaisesRegex(ValueError, 'duplicate branch differs'):
            subject.field_rows(changed, self.secs, table)
        changed = self.patched(0x30d250b, b'\x90')
        with self.assertRaisesRegex(ValueError, 'transfer opcode differs'):
            subject.field_rows(changed, self.secs, table)

    def test_historical_digest_is_mandatory(self):
        with self.assertRaisesRegex(ValueError, 'SHA-256'):
            subject.check_historical(b'not the historical target', self.image)

    def test_missing_field_routes_and_corruption_controls(self):
        rows = subject.missing_rows(self.image, self.secs)
        self.assertEqual([row[0] for row in rows],
                         ['hardfork_height', 'height', 'time', 'prev_time',
                          'next_oid', 'next_lid'])
        self.assertEqual(rows[1][7], 'present')
        self.assertEqual(rows[5][19], '0x30d3792')
        changed = self.patched(0x30d3748, b'\x74')
        self.assertEqual(subject.transfer(changed, self.secs, 0x30d3748, 'jcc8')[0], 0x30d3792)
        with self.assertRaisesRegex(ValueError, 'missing-field route differs'):
            subject.missing_rows(changed, self.secs)
        changed = self.patched(0x30d3749, b'\x00')
        with self.assertRaisesRegex(ValueError, 'missing-field route differs'):
            subject.missing_rows(changed, self.secs)
        changed = self.patched(0x459e8c, b'X')
        with self.assertRaisesRegex(ValueError, 'missing-field route differs'):
            subject.missing_rows(changed, self.secs)
        changed = self.patched(0x30d34b9, b'\x90')
        with self.assertRaisesRegex(ValueError, 'instruction bytes differ'):
            subject.missing_rows(changed, self.secs)

    def test_sequence_count_checks_and_corruption_controls(self):
        rows = subject.sequence_rows(self.image, self.secs)
        self.assertEqual([row[0] for row in rows], [0, 1, 2, 3, 4, 5])
        self.assertEqual([row[11] for row in rows], [0, 2, 2, 5, 5, 5])
        changed = self.patched(0x30d32f7, b'\x75')
        with self.assertRaisesRegex(ValueError, 'sequence count branch differs'):
            subject.sequence_rows(changed, self.secs)
        changed = self.patched(0x30d3834 + 3, b'\x04')
        with self.assertRaisesRegex(ValueError, 'instruction bytes differ'):
            subject.sequence_rows(changed, self.secs)
        changed = self.patched(0x30d39fc, b'\x06')
        with self.assertRaisesRegex(ValueError, 'formatter operands differ'):
            subject.sequence_rows(changed, self.secs)

    def test_numeric_key_clamps_and_table_boundaries(self):
        _, table = subject.table_rows(self.image, self.secs)
        rows = subject.numeric_key_rows(self.image, self.secs, table)
        self.assertEqual([row[5] for row in rows], [59, 16, 13])
        self.assertEqual(rows[2][10:], ['0x30d219a', '0x30d20b1'])
        changed = self.patched(0x348ecf8 + 10, b'\x0c')
        with self.assertRaisesRegex(ValueError, 'clamp bytes differ'):
            subject.numeric_key_rows(changed, self.secs, table)
        bad_table = dict(table)
        del bad_table[('context_field_index', 13)]
        with self.assertRaisesRegex(ValueError, 'clamp and table bounds disagree'):
            subject.numeric_key_rows(self.image, self.secs, bad_table)
        changed = self.patched(0x30d2172 + 2, b'\x00\x00\x00\x00')
        with self.assertRaisesRegex(ValueError, 'call slot differs'):
            subject.numeric_key_rows(changed, self.secs, table)

    def test_selector_requires_exact_bytes_value(self):
        class FakeBytes(bytes):
            pass
        image = bytearray(0x100)
        struct.pack_into('<i', image, 12, 0x10)
        image[0x10:0x19] = b'\xb1\x02\x88\x48\x01\xc6\x00\x09\xc3'
        secs = [{'name': '.text', 'type': 1, 'flags': 6,
                 'address': 0x1000, 'offset': 0, 'size': 0x100}]
        args = (bytes(image), secs, 0x1000, 0x1100, 0x1000, 3, 14, 13)
        self.assertEqual(subject.selector(*args, b'height'), 2)
        for bad in (FakeBytes(b'height'), bytearray(b'height'), 'height'):
            with self.subTest(value=type(bad).__name__):
                with self.assertRaises(ValueError):
                    subject.selector(*args, bad)
        self.assertEqual(subject.selector(*args, b'he'), 13)

    def test_selector_rejects_corrupt_opcode(self):
        changed = self.patched(0x41fc115, b'\xff')
        with self.assertRaisesRegex(ValueError, 'unsupported selector'):
            subject.classify_context(changed, self.secs, b'height')

    def test_selector_changed_table_changes_classification(self):
        table = 0x7c7160
        bad_delta = struct.pack('<i', 0x41fc477 - table)
        changed = self.patched(table + 3 * 4, bad_delta)
        self.assertEqual(subject.classify_context(changed, self.secs, b'height'), 13)
        self.assertEqual(subject.classify_context(self.image, self.secs, b'height'), 2)

    def test_changed_window_is_rejected(self):
        changed = self.patched(0x30d23a6, b'\x90')
        with self.assertRaisesRegex(ValueError, 'instruction bytes differ'):
            subject.selected_windows(changed, self.secs)

    def test_changed_branch_is_rejected(self):
        changed = self.patched(0x30d23af + 2, b'\x00\x00\x00\x00')
        with self.assertRaisesRegex(ValueError, 'transfer target differs'):
            subject.edge_rows(changed, self.secs)
        changed = self.patched(0x30d2499 + 1, b'\x00\x00\x00\x00')
        with self.assertRaisesRegex(ValueError, 'transfer target differs'):
            subject.edge_rows(changed, self.secs)

    def test_changed_operand_is_rejected(self):
        changed = self.patched(0x30d31ba + 3, b'\x29')
        with self.assertRaisesRegex(ValueError, 'operand value differs'):
            subject.operand_rows(changed, self.secs)

    def test_changed_fde_body_is_rejected_even_with_new_input_hash(self):
        changed = self.patched(0x30d31ba, b'\x90')
        digest = hashlib.sha256(changed).hexdigest()
        with self.assertRaisesRegex(ValueError, 'FDE body mismatch'):
            subject.build(changed, expected_digest=digest)

    def test_duplicate_and_wrong_relocations_are_rejected(self):
        rela = subject.named_section(self.secs, '.rela.dyn')
        first = rela['offset']
        original_slot = struct.unpack_from('<Q', self.image, first)[0]
        self.assertNotIn(original_slot, (0x64e2580, 0x64df508, 0x64767a8))
        duplicate = bytearray(self.image)
        struct.pack_into('<Q', duplicate, first, 0x64e2580)
        with self.assertRaisesRegex(ValueError, 'duplicate selected relocation'):
            subject.selected_relocations(duplicate, self.secs)
        del duplicate
        _, found = subject.selected_relocations(self.image, self.secs)
        wrong = bytearray(self.image)
        pos = found[0x64e2580][3]
        struct.pack_into('<Q', wrong, pos + 8, 7)
        with self.assertRaisesRegex(ValueError, 'relative relocation differs'):
            subject.selected_relocations(wrong, self.secs)

    def test_copy_symbol_name_is_checked(self):
        dynstr = subject.named_section(self.secs, '.dynstr')
        start = dynstr['offset']
        pos = self.image.find(b'memcpy\x00', start, start + dynstr['size'])
        self.assertGreaterEqual(pos, start)
        changed = bytearray(self.image)
        changed[pos] ^= 1
        with self.assertRaisesRegex(ValueError, 'copy symbol name differs'):
            subject.selected_relocations(changed, self.secs)

    def test_location_line_corruption_is_rejected(self):
        changed = self.patched(0x64767a8 + 16, b'\x7c\x00\x00\x00')
        _, relocs = subject.selected_relocations(changed, self.secs)
        with self.assertRaisesRegex(ValueError, 'Location record differs'):
            subject.location_row(changed, self.secs, relocs)

    def test_file_backed_range_controls(self):
        data = b'abcdef'
        row = {'type': 1, 'flags': 2, 'address': 0x100, 'offset': 0, 'size': 6}
        self.assertEqual(subject.read_va(data, [row], 0x100, 6)[0], data)
        for va, size in ((0x106, 1), (0x105, 2), (0x100, 0), (-1, 1), ((1 << 64) - 1, 2)):
            with self.subTest(va=va, size=size):
                with self.assertRaises(ValueError):
                    subject.read_va(data, [row], va, size)
        with self.assertRaisesRegex(ValueError, 'ambiguous'):
            subject.read_va(data, [row, dict(row)], 0x100, 1)
        with self.assertRaisesRegex(ValueError, 'unmapped'):
            subject.read_va(data, [dict(row, type=8)], 0x100, 1)
        with self.assertRaisesRegex(ValueError, 'unmapped'):
            subject.read_va(data, [dict(row, flags=0)], 0x100, 1)

    def test_read_va_requires_exact_bytes_data(self):
        class FakeBytes(bytes):
            pass
        row = {'type': 1, 'flags': 2, 'address': 0x100, 'offset': 0, 'size': 6}
        self.assertEqual(subject.read_va(b'abcdef', [row], 0x100, 6),
                         (b'abcdef', 0))
        for bad in (bytearray(b'abcdef'), FakeBytes(b'abcdef'),
                    memoryview(b'abcdef')):
            with self.subTest(data=type(bad).__name__):
                with self.assertRaises(ValueError):
                    subject.read_va(bad, [row], 0x100, 6)
        with self.assertRaises(ValueError):
            subject.read_va(b'abcdef', [row], 0x106, 1)

    def test_name_sections_are_unique_and_file_backed(self):
        row = {'name': '.x', 'type': 1}
        self.assertEqual(subject.named_section([row], '.x'), row)
        with self.assertRaises(ValueError):
            subject.named_section([row, dict(row)], '.x')
        with self.assertRaises(ValueError):
            subject.named_section([dict(row, type=8)], '.x')

    def test_named_section_requires_exact_name(self):
        class FakeStr(str):
            def __eq__(self, other):
                return True
        row = {'name': '.text', 'type': 1}
        self.assertIs(subject.named_section([row], '.text'), row)
        with self.assertRaises(ValueError):
            subject.named_section([row], FakeStr('.nope'))
        stored = [{'name': FakeStr('.evil'), 'type': 1},
                  {'name': '.text', 'type': 1}]
        self.assertIs(subject.named_section(stored, '.text'), stored[1])
        with self.assertRaises(ValueError):
            subject.named_section(stored[:1], '.text')
        with self.assertRaises(ValueError):
            subject.named_section([row], '.nope')

    def test_rip_relative_rejects_empty_prefix(self):
        sec = {'name': '.text', 'type': 1, 'flags': 6, 'address': 0x100,
               'offset': 0, 'size': 7}
        data = b'\x48\x8d\x0d\x00\x00\x00\x00'
        self.assertEqual(subject.rip_relative(data, [sec], 0x100, b'\x48\x8d\x0d'),
                         (0x107, data, 0))
        with self.assertRaises(ValueError):
            subject.rip_relative(data, [sec], 0x100, b'')

    def test_layout_identity_and_negative_controls(self):
        rows, values = subject.operand_rows(self.image, self.secs)
        self.assertEqual(len(rows), 62)
        record = subject.derive_flow(values)
        self.assertEqual(record['context_height_offset'], '0x28')
        self.assertEqual(record['outer_allocated_initial_offset'], '0x10')
        self.assertEqual(subject.verify_wrapper_initial(values), 6)
        self.assertEqual(subject.verify_sequence_flow(values), 6)
        for key in ('locus_height_local_d', 'exchange_height_source_a',
                    'wrapper_height_dest', 'outer_source'):
            altered = dict(values)
            altered[key] += 1
            with self.subTest(key=key), self.assertRaises(ValueError):
                subject.derive_flow(altered)
        altered = dict(values)
        altered['wrapper_initial_dest'] += 1
        with self.assertRaises(ValueError):
            subject.verify_wrapper_initial(altered)
        altered = dict(values)
        altered['sequence_height_output'] += 1
        with self.assertRaises(ValueError):
            subject.verify_sequence_flow(altered)

    def test_bytes_at_requires_exact_expected(self):
        class FakeBytes(bytes):
            pass
        class FakeStr(str):
            pass
        row = {'type': 1, 'flags': 2, 'address': 0x100, 'offset': 0, 'size': 6}
        self.assertEqual(subject.bytes_at(b'abcdef', [row], 0x100, b'abc'), 0)
        self.assertEqual(subject.bytes_at(b'abcdef', [row], 0x100, '616263'), 0)
        for bad in (FakeBytes(b'abc'), bytearray(b'abc'), FakeStr('616263')):
            with self.subTest(expected=type(bad).__name__):
                with self.assertRaises(ValueError):
                    subject.bytes_at(b'abcdef', [row], 0x100, bad)
        with self.assertRaises(ValueError):
            subject.bytes_at(b'abcdef', [row], 0x100, b'abd')

    def test_rip_relative_requires_exact_prefix(self):
        class FakeBytes(bytes):
            pass
        sec = {'name': '.text', 'type': 1, 'flags': 6, 'address': 0x100,
               'offset': 0, 'size': 7}
        data = b'\x48\x8d\x0d\x00\x00\x00\x00'
        self.assertEqual(subject.rip_relative(data, [sec], 0x100, b'\x48\x8d\x0d'),
                         (0x107, data, 0))
        for bad in (FakeBytes(b'\x48\x8d\x0d'), bytearray(b'\x48\x8d\x0d')):
            with self.subTest(prefix=type(bad).__name__):
                with self.assertRaises(ValueError):
                    subject.rip_relative(data, [sec], 0x100, bad)
        with self.assertRaises(ValueError):
            subject.rip_relative(data, [sec], 0x100, b'\x48\x8d\x05')

    def test_scalar_boundaries_and_sign(self):
        examples = [(0x00, b'', ('tag9', 0, 0)),
                    (0x7f, b'', ('tag9', 127, 0)),
                    (0xcc, b'\xff', ('tag9', 255, 1)),
                    (0xcd, b'\x80\x00', ('tag9', 32768, 2)),
                    (0xce, b'\xff' * 4, ('tag9', (1 << 32) - 1, 4)),
                    (0xcf, b'\xff' * 8, ('tag9', (1 << 64) - 1, 8)),
                    (0xd0, b'\x7f', ('tag9', 127, 1)),
                    (0xd0, b'\x80', ('negative_format_boundary', -128, 1)),
                    (0xd3, b'\x80' + b'\x00' * 7, ('negative_format_boundary', -(1 << 63), 8)),
                    (0xff, b'', ('negative_format_boundary', -1, 0)),
                    (0xc0, b'', ('other_marker_boundary', None, 0))]
        for marker, payload, expected in examples:
            with self.subTest(marker=marker, payload=payload):
                self.assertEqual(subject.scalar_model(marker, payload), expected)

    def test_scalar_requires_exact_bytes_payload(self):
        class FakeBytes(bytes):
            pass
        self.assertEqual(subject.scalar_model(0xcc, b'\xff'), ('tag9', 255, 1))
        for bad in (FakeBytes(b'\xff'), bytearray(b'\xff'), 'x'):
            with self.subTest(payload=type(bad).__name__):
                with self.assertRaises(ValueError):
                    subject.scalar_model(0xcc, bad)
        self.assertEqual(subject.scalar_model(0xcc, b''), ('short_tag1', None, 0))

    def test_scalar_short_payload_at_every_width(self):
        for marker, width in ((0xcc, 1), (0xcd, 2), (0xce, 4), (0xcf, 8),
                              (0xd0, 1), (0xd1, 2), (0xd2, 4), (0xd3, 8)):
            for n in range(width):
                with self.subTest(marker=marker, length=n):
                    self.assertEqual(subject.scalar_model(marker, bytes(n)), ('short_tag1', None, n))
            self.assertEqual(subject.scalar_model(marker, bytes(width + 1)), ('tag9', 0, width))

    def test_scalar_invalid_inputs_are_rejected(self):
        for marker, payload in ((-1, b''), (256, b''), (1, 'x'), (True, b'')):
            with self.subTest(marker=marker, payload=payload), self.assertRaises(ValueError):
                subject.scalar_model(marker, payload)

    def test_full_extraction_selected_metrics(self):
        import json
        result = subject.build(self.image)
        self.assertEqual(len(result), 17)
        summary = json.loads(result['summary.json'])
        self.assertEqual(summary['selected_fdes'], 9)
        self.assertEqual(summary['relative_table_cells'], 209)
        self.assertEqual(summary['context_field_guards'], 13)
        self.assertEqual(summary['context_missing_checks'], 6)
        self.assertEqual(summary['context_sequence_count_checks'], 6)
        self.assertEqual(summary['numeric_key_clamps'], 3)
        self.assertEqual(summary['context_single_byte_substitutions'], 36465)
        self.assertEqual(summary['exchange_single_byte_substitutions'], 1275)
        self.assertEqual(summary['synthetic_scalar_cases'], 67)
        self.assertIn(b'hardfork_height\t15\t0', result['keys.tsv'])


class FlowProjectionExactValuesTest(unittest.TestCase):
    """Flow projections refuse missing or non-exact-int values with ValueError."""

    def test_missing_and_aliased_values_refused(self):
        import re as _re
        from pathlib import Path as _P
        src = _P(subject.__file__).read_text(encoding='utf-8')
        keys = sorted(set(_re.findall(r"v\['([a-z_]+)'\]",
                        src.split('def derive_flow')[1].split('def scalar_model')[0])))
        base = {k: 0 for k in keys}
        for bad in ({}, dict(base, locus_height_copy_length='x'),
                    dict(base, context_height_output=True),
                    dict(base, context_initial_output=16.0),
                    dict(base, outer_source=None)):
            with self.assertRaises(ValueError):
                subject.derive_flow(bad)
        with self.assertRaises(ValueError):
            subject.verify_wrapper_initial({})
        with self.assertRaises(ValueError):
            subject.verify_sequence_flow({'sequence_initial_save': 'a'})


class FlowExactFieldKeysTest(unittest.TestCase):
    VALUES = {'context_height_output': 32, 'context_initial_output': 16,
              'sequence_height_load': 124, 'sequence_height_output': 24,
              'sequence_height_save': 132, 'sequence_initial_load': 116,
              'sequence_initial_output': 16, 'sequence_initial_save': 116,
              'sequence_stage_base': 100}

    def test_respelled_flow_fields_refused(self):
        class Resp(str):
            pass

        self.assertEqual(subject.verify_sequence_flow(self.VALUES), 6)
        # An unrelated respelled extra key stays unread.
        extra = dict(self.VALUES)
        extra[Resp('bogus')] = 1
        self.assertEqual(subject.verify_sequence_flow(extra), 6)
        for field in self.VALUES:
            respelled = {Resp(k) if k == field else k: v
                         for k, v in self.VALUES.items()}
            with self.subTest(field=field), self.assertRaises(ValueError):
                subject.verify_sequence_flow(respelled)



class AbciBinaryContextSurrogateJsonTest(unittest.TestCase):
    def test_json_refuses_surrogate_text(self):
        # Exact str keys/values were accepted without a UTF-8
        # check, so a lone surrogate rendered as the invalid
        # JSON escape for U+D800 instead of refusing.
        self.assertEqual(subject.json_bytes({'a': 'x'}),
                         b'{\n  "a": "x"\n}\n')
        for bad in ({'a': '\ud800'}, {'\ud800': 1}, {'a': ['\udfff']}):
            with self.assertRaises(ValueError):
                subject.json_bytes(bad)

if __name__ == '__main__':
    unittest.main()
