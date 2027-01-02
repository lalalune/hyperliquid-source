"""Validated-identity controls for abci_preflight_result115.

The committed RE-017 packet and synthetic images are the positive
controls; every aliased spelling the old reader accepted (bool/float
widths and destinations, upper-case or spaced hex, list specs, clock
words as bytes, non-canonical ULEB128, a Location path reported as the
suffix it merely ends with, TSV/JSON coercions, partial writes) must be
refused with ValueError.  The pinned node-115 binary is not needed.
"""

import csv
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import abci_preflight_result115 as subject
from elf_index import sections

PACKET = ROOT / 'research/work-items/RE-017-abci-preflight-result-115'


def sec(name='.text', address=0x100, offset=0, size=4, type_=1, flags=6):
    return {'name': name, 'type': type_, 'flags': flags,
            'address': address, 'offset': offset, 'size': size}


class PacketControls(unittest.TestCase):
    def test_tables_validate_and_match_packet_summary(self):
        subject._validate_tables()
        self.assertEqual(
            (len(subject.FUNCTIONS), len(subject.WINDOWS), len(subject.TRANSFERS),
             len(subject.OPERANDS), len(subject.LITERALS)),
            (14, 70, 135, 91, 7))
        summary = json.loads((PACKET / 'summary.json').read_text(encoding='utf-8'))
        self.assertEqual(summary['target_sha256'], subject.SHA256)
        self.assertEqual(
            (summary['selected_fdes'], summary['selected_windows'],
             summary['selected_transfers'], summary['selected_operands'],
             summary['selected_literals'], summary['unwind_call_links'],
             summary['lsda_rows']),
            (14, 70, 135, 91, 7, 60, 174))
        for name, table in (('functions', subject.FUNCTIONS), ('windows', subject.WINDOWS),
                            ('transfers', subject.TRANSFERS), ('operands', subject.OPERANDS),
                            ('literals', subject.LITERALS)):
            with (PACKET / (name + '.tsv')).open(newline='') as f:
                rows = list(csv.reader(f, delimiter='\t'))
            self.assertEqual([row[0] for row in rows[1:]],
                             [row[0] for row in table], name)

    def test_packet_manifest_and_canonical_json(self):
        for line in (PACKET / 'MANIFEST.sha256').read_text(encoding='utf-8').splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(),
                             digest, name)
        for name in ('summary.json', 'joins.json', 'location.json'):
            text = (PACKET / name).read_text(encoding='utf-8')
            self.assertEqual(subject._render_json(json.loads(text)), text, name)
        location = json.loads((PACKET / 'location.json').read_text(encoding='utf-8'))
        self.assertEqual((location['path'], location['path_length'],
                          location['line'], location['column']),
                         ('l1/src/abci/state.rs', 20, 460, 78))

    def test_synthetic_packet_rows_recompute_byte_for_byte(self):
        cases = [
            ('predicate_zero', 0, 0x1a2, 0x1a2, 1, 0x1a2, 4, 7),
            ('precheck_rejected', 1, 0x123, 0x1a2, 1, 0x1a2, 4, 7),
            ('item_variant', 1, 0x1a2, 0x123, 1, 0x1a2, 4, 7),
            ('item_not_admitted', 1, 0x1a2, 0x1a2, 0, 0x1a2, 4, 7),
            ('inner_rejected', 1, 0x1a2, 0x1a2, 1, 0x123, 4, 7),
            ('two_success', 1, 0x1a2, 0x1a2, 1, 0x1a2, 4, 7),
            ('both_saturated', 1, 0x1a2, 0x1a2, 1, 0x1a2,
             subject.U64_MAX, subject.U64_MAX),
            ('one_below_saturated', 1, 0x1a2, 0x1a2, 1, 0x1a2,
             subject.U64_MAX - 1, subject.U64_MAX - 1),
        ]
        rows = []
        for label, pred, pre, item, admitted, inner, first, second in cases:
            x, y, outcome = subject.selected_counter_case(
                pred != 0, pre, item, admitted != 0, inner, first, second)
            rows.append([label, pred, hex(pre), hex(item), admitted, hex(inner),
                         hex(first), hex(second), hex(x), hex(y), outcome])
        rendered = subject._render_tsv(
            ['case', 'predicate_nonzero', 'pre_tag', 'item_tag', 'admitted',
             'inner_tag', 'initial_first', 'initial_second', 'final_first',
             'final_second', 'outcome'], rows)
        self.assertEqual(rendered, (PACKET / 'synthetic-counters.tsv').read_text(encoding='utf-8'))
        state_rows = []
        for label, tag, count in [('initialize', 0, 4), ('advance', 1, 4),
                                  ('saturated', 1, subject.U64_MAX),
                                  ('low32_tag_only', (1 << 32) | 1, 4)]:
            new_tag, new_count = subject.item_state_advance(tag, count)
            state_rows.append([label, hex(tag), hex(count), hex(new_tag), hex(new_count)])
        self.assertEqual(
            subject._render_tsv(['case', 'initial_tag_word', 'initial_count',
                                 'final_tag_word', 'final_count'], state_rows),
            (PACKET / 'synthetic-item-state.tsv').read_text(encoding='utf-8'))
        mode2_rows = []
        for label, counter, height in [('matches', 5, 6), ('mismatch', 5, 7),
                                       ('wraps_to_zero', subject.U64_MAX, 0),
                                       ('wrap_mismatch', subject.U64_MAX, subject.U64_MAX)]:
            updated, matched = subject.sequential_mode2_check(counter, height)
            mode2_rows.append([label, hex(counter), hex(height), hex(updated), int(matched)])
        self.assertEqual(
            subject._render_tsv(['case', 'initial_counter', 'height',
                                 'updated_counter', 'matched'], mode2_rows),
            (PACKET / 'synthetic-mode2.tsv').read_text(encoding='utf-8'))

    def test_every_transfer_spec_decodes_to_its_destination(self):
        for label, site, raw_hex, dest, kind in subject.TRANSFERS:
            self.assertEqual(subject.decode_transfer(site, bytes.fromhex(raw_hex)),
                             (kind, dest), label)
            owner = next(start for _, start, end in subject.FUNCTIONS
                         if start <= site < end)
            self.assertTrue(subject.contained_in_window(
                owner, site, len(bytes.fromhex(raw_hex))), label)


class SectionIdentity(unittest.TestCase):
    def test_real_local_elf_sections_read_exactly(self):
        for path in ('/bin/ls', sys.executable):
            data = Path(path).read_bytes()
            secs = sections(data)
            text = subject.section_once(secs, '.text')
            raw = subject.read_va(data, secs, text['address'], 16, True)
            self.assertEqual(raw, data[text['offset']:text['offset'] + 16], path)
            self.assertEqual(subject.file_offset(data, secs, text['address'], 16, True),
                             (text['offset'], '.text'), path)

    def test_section_record_aliases_rejected(self):
        good = sec()
        self.assertEqual(subject.file_offset(b'abcd', [good], 0x100, 4, True), (0, '.text'))
        bad_secs = [
            [{'type': 1}], [dict(good, extra=1)], [dict(good, address=True)],
            [dict(good, offset=-2)], [dict(good, size=4.0)],
            [dict(good, address=(1 << 64) - 2)],
            [dict(good, name=7)], [dict(good, type=False)],
            {'.text': good}, (good,), 'secs',
        ]
        for secs in bad_secs:
            with self.subTest(secs=repr(secs)[:60]), self.assertRaises(ValueError):
                subject.file_offset(b'abcd', secs, 0x100, 2)
        for executable in (1, 0, 'yes', None):
            with self.subTest(executable=executable), self.assertRaises(ValueError):
                subject.file_offset(b'abcd', [good], 0x100, 2, executable)
        for data in ('abcd', memoryview(b'abcd'), [97, 98, 99, 100]):
            with self.subTest(data=type(data)), self.assertRaises(ValueError):
                subject.read_va(data, [good], 0x100, 2)
        # bytearray image bytes stay readable (existing synthetic fixtures).
        self.assertEqual(subject.read_va(bytearray(b'abcd'), [good], 0x100, 2), b'ab')
        with self.assertRaises(ValueError):
            subject.section_once([good], 7)
        with self.assertRaises(ValueError):
            subject.section_once([dict(good, type=False)], '.text')


class SpecIdentity(unittest.TestCase):
    def test_window_spec_aliases_rejected(self):
        label, owner, start, end, _ = subject.WINDOWS[0]
        raw = bytes(end - start)
        digest = hashlib.sha256(raw).hexdigest()
        fake = [sec(address=start, size=len(raw))]
        spec = (label, owner, start, end, digest)
        self.assertEqual(subject.checked_window(raw, fake, spec,
                                                {'start': owner, 'end': end}), raw)
        bad = [list(spec), spec[:4], (7, owner, start, end, digest),
               (label, True, start, end, digest), (label, owner, start, end, digest.upper()),
               (label, owner, start, end, 'zz' * 32)]
        for bad_spec in bad:
            with self.subTest(spec=repr(bad_spec)[:60]), self.assertRaises(ValueError):
                subject.checked_window(raw, fake, bad_spec, {'start': owner, 'end': end})
        for fde in ({'start': owner}, {'start': True, 'end': end}, [owner, end]):
            with self.subTest(fde=repr(fde)), self.assertRaises(ValueError):
                subject.checked_window(raw, fake, spec, fde)

    def test_transfer_and_operand_spec_aliases_rejected(self):
        label, site, raw_hex, dest, kind = subject.TRANSFERS[0]
        raw = bytes.fromhex(raw_hex)
        fake = [sec(address=site, size=len(raw))]
        spec = (label, site, raw_hex, dest, kind)
        self.assertEqual(subject.checked_transfer(raw, fake, spec), (raw, kind, dest))
        spaced = ' '.join(raw_hex[i:i + 2] for i in range(0, len(raw_hex), 2))
        bad = [list(spec), (label, site, raw_hex.upper(), dest, kind),
               (label, site, spaced, dest, kind),
               (label, site, raw_hex, float(dest), kind),
               (label, site, raw_hex, dest, 'branch'),
               (label, site, raw_hex, True, kind)]
        for bad_spec in bad:
            with self.subTest(spec=repr(bad_spec)[:60]), self.assertRaises(ValueError):
                subject.checked_transfer(raw, fake, bad_spec)
        olabel, osite, prefix, width, suffix = next(
            row for row in subject.OPERANDS if row[3] == 1)
        oraw = bytes.fromhex(prefix) + b'\x07' + bytes.fromhex(suffix)
        ofake = [sec(address=osite, size=len(oraw))]
        ospec = (olabel, osite, prefix, width, suffix)
        self.assertEqual(subject.checked_operand(oraw, ofake, ospec), (oraw, 7))
        bad_ops = [list(ospec), (olabel, osite, prefix.upper(), width, suffix),
                   (olabel, osite, prefix, True, suffix),
                   (olabel, osite, prefix, 1.0, suffix),
                   (olabel, osite, prefix, 3, suffix),
                   (olabel, osite, prefix, width, suffix.upper() or '0')]
        for bad_spec in bad_ops:
            with self.subTest(spec=repr(bad_spec)[:60]), self.assertRaises(ValueError):
                subject.checked_operand(oraw, ofake, bad_spec)

    def test_decode_transfer_exact_bytes_only(self):
        self.assertEqual(subject.decode_transfer(0x1000, b'\xe8\x00\x00\x00\x00'),
                         ('call', 0x1005))
        self.assertEqual(subject.decode_transfer(0x1000, b'\xeb\xfe'), ('jmp', 0x1000))
        # BinaryEvidenceTests decodes a damaged bytearray copy of every transfer:
        # it reads like the bytes it holds, and damage moves the destination.
        self.assertEqual(subject.decode_transfer(0x1000, bytearray(b'\xe8\x00\x00\x00\x00')),
                         ('call', 0x1005))
        self.assertEqual(subject.decode_transfer(0x1000, bytearray(b'\xe8\x01\x00\x00\x00')),
                         ('call', 0x1006))

        class AliasBytes(bytes):
            pass

        for raw in (AliasBytes(b'\xe8\x00\x00\x00\x00'), [0xe8, 0, 0, 0, 0],
                    '\xe8\x00\x00\x00\x00', b'', bytearray(), memoryview(b'\xeb\xfe')):
            with self.subTest(raw=type(raw)), self.assertRaises(ValueError):
                subject.decode_transfer(0x1000, raw)

    def test_literal_length_names_its_text(self):
        label, site, va, length_label, expected = subject.LITERALS[0]
        ref = b'\x48\x8d\x3d' + struct.pack('<i', va - site - 7)
        data = ref + expected.encode('ascii')
        fake = [sec(address=site, size=len(ref)),
                sec(name='.rodata', address=va, offset=len(ref),
                    size=len(expected), flags=2)]
        spec = (label, site, va, length_label, expected)
        self.assertEqual(subject.checked_literal(data, fake, spec, len(expected)),
                         (ref, expected.encode('ascii')))
        for length in (len(expected) - 1, True, float(len(expected)), 0):
            with self.subTest(length=length), self.assertRaises(ValueError):
                subject.checked_literal(data, fake, spec, length)
        with self.assertRaises(ValueError):
            subject.checked_literal(data, fake, list(spec), len(expected))


class LocationIdentity(unittest.TestCase):
    @staticmethod
    def fixture(path=b'l1/src/abci/state.rs', line=460, column=78):
        data = bytearray(96)
        location, path_va, site = 0x64aa208, 0x443168, 0x5485129
        data[0:7] = b'\x4c\x8d\x05' + struct.pack('<i', location - site - 7)
        struct.pack_into('<QQII', data, 8, 0, len(path), line, column)
        data[32:32 + len(path)] = path
        struct.pack_into('<QQq', data, 56, location, 8, path_va)
        secs = [sec(address=site, size=7),
                sec(name='.data.rel.ro', address=location, offset=8, size=24,
                    type_=3, flags=3),
                sec(name='.rodata', address=path_va, offset=32, size=len(path), flags=2),
                sec(name='.rela.dyn', address=0x1000, offset=56, size=24, type_=4, flags=2)]
        return data, secs, location

    def test_location_positive_and_actual_path_reported(self):
        data, secs, _ = self.fixture()
        record = subject.read_location(data, secs)
        self.assertEqual((record['path'], record['line'], record['column']),
                         ('l1/src/abci/state.rs', 460, 78))
        prefixed, psecs, location = self.fixture(b'xxl1/src/abci/state.rs')
        relocated = subject.relocated_location(prefixed, psecs, location)
        self.assertEqual(relocated['path'], 'xxl1/src/abci/state.rs')
        self.assertEqual(relocated['path_length'], 22)
        with self.assertRaises(ValueError):
            subject.read_location(prefixed, psecs)

    def test_location_malformed_records_rejected_cleanly(self):
        data, secs, location = self.fixture(line=0, column=0)
        with self.assertRaises(ValueError):
            subject.relocated_location(data, secs, location)
        data, secs, location = self.fixture()
        beyond = [dict(s) for s in secs]
        beyond[3]['size'] = 2400
        with self.assertRaises(ValueError):
            subject.relocated_location(data, beyond, location)
        negative = [dict(s) for s in secs]
        negative[3]['offset'] = -24
        with self.assertRaises(ValueError):
            subject.relocated_location(data, negative, location)
        for va in (True, float(location), '0x64aa208'):
            with self.subTest(va=va), self.assertRaises(ValueError):
                subject.relocated_location(data, secs, va)


class ModelIdentity(unittest.TestCase):
    @staticmethod
    def lsda(table):
        return b'\xff\x9b' + bytes([2 + len(table), 1, len(table)]) + table

    def test_lsda_canonical_uleb_only(self):
        blob = self.lsda(bytes((0, 5, 6, 0, 6, 3, 0, 0)))
        self.assertEqual(subject.parse_lsda(blob, 0, 100, 120),
                         [(100, 105, 106, 0, '00050600'), (106, 109, None, 0, '06030000')])
        self.assertEqual(subject.parse_lsda(bytearray(blob), 0, 100, 120),
                         subject.parse_lsda(blob, 0, 100, 120))
        bad = [self.lsda(bytes((0x80, 0x00, 5, 6, 0))),
               self.lsda(bytes((0, 5, 6, 0xff, 0xff, 0xff, 0xff, 0xff,
                                0xff, 0xff, 0xff, 0xff, 0x7f)))]
        for blob in bad:
            with self.subTest(blob=blob.hex()), self.assertRaises(ValueError):
                subject.parse_lsda(blob, 0, 100, 120)
        for start in (True, 0.0, '0'):
            with self.subTest(start=start), self.assertRaises(ValueError):
                subject.parse_lsda(blob, start, 100, 120)
        with self.assertRaises(ValueError):
            subject.parse_lsda(list(blob), 0, 100, 120)

    def test_clock_words_are_exact_tuples(self):
        self.assertTrue(subject.clock_is_later((1, 2, 3), (1, 2, 2)))
        self.assertFalse(subject.clock_is_later((0xffffffff, 0, 0), (0, 0, 0)))
        for new in (b'\x01\x02\x03', [1, 2, 3], (x for x in (1, 2, 3)), '123'):
            with self.subTest(new=type(new)), self.assertRaises(ValueError):
                subject.clock_is_later(new, (1, 2, 2))

    def test_verify_digest_exact_bytes_and_canonical_expected(self):
        with self.assertRaisesRegex(ValueError, 'SHA-256'):
            subject.verify_digest(b'x', '0' * 64)
        for data in (bytearray(b'x'), memoryview(b'x'), 'x'):
            with self.subTest(data=type(data)), self.assertRaises(ValueError):
                subject.verify_digest(data)
        for expected in (subject.SHA256.upper(), subject.SHA256.encode(), None, 7):
            with self.subTest(expected=repr(expected)[:30]), self.assertRaises(ValueError):
                subject.verify_digest(b'x', expected)
        with self.assertRaises(ValueError):
            subject.historical_crosscheck(b'x', bytearray(b'y'))

    def test_table_mutation_is_refused(self):
        label, owner, start, end, digest = subject.WINDOWS[0]
        self.assertTrue(subject.contained_in_window(owner, start, 1))
        original = subject.WINDOWS
        try:
            subject.WINDOWS = original + [original[0]]
            with self.assertRaises(ValueError):
                subject.contained_in_window(owner, start, 1)
            subject.WINDOWS = [(label, owner, start, end, digest.upper())] + original[1:]
            with self.assertRaises(ValueError):
                subject._validate_tables()
        finally:
            subject.WINDOWS = original
        self.assertTrue(subject.contained_in_window(owner, start, 1))


class WriterIdentity(unittest.TestCase):
    def test_tsv_exact_cells_and_atomic_render(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'x.tsv'
            subject.tsv(path, ['a', 'b'], [['x', 1], ['', 0]])
            self.assertEqual(path.read_text(encoding='utf-8'), 'a\tb\nx\t1\n\t0\n')
            before = path.read_text(encoding='utf-8')
            bad = [(['a', 'a'], [[1, 2]]), (['a'], [['x\ty']]), (['a'], [['x\ny']]),
                   (['a'], [[None]]), (['a'], [[True]]), (['a'], [[1.5]]),
                   (['a', 'b'], [[1]]), (['a'], (row for row in [[1]])),
                   (['A'], [[1]]), ([], [])]
            for header, rows in bad:
                with self.subTest(header=header, rows=repr(rows)[:40]):
                    with self.assertRaises(ValueError):
                        subject.tsv(path, header, rows)
                    self.assertEqual(path.read_text(encoding='utf-8'), before)
            with self.assertRaises(ValueError):
                subject.tsv(str(path), ['a'], [[1]])

    def test_dump_json_exact_values_and_atomic_render(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'x.json'
            subject.dump_json(path, {'b': [1, 'x'], 'a': None})
            self.assertEqual(path.read_text(encoding='utf-8'),
                             '{\n  "a": null,\n  "b": [\n    1,\n    "x"\n  ]\n}\n')
            before = path.read_text(encoding='utf-8')
            cyclic = []
            cyclic.append(cyclic)
            bad = [{'a': float('nan')}, {'a': float('inf')}, {'a': (1, 2)},
                   {1: 'a'}, {'a': b'x'}, cyclic, {'a': '\ud800'}]
            for value in bad:
                with self.subTest(value=repr(value)[:40]):
                    with self.assertRaises(ValueError):
                        subject.dump_json(path, value)
                    self.assertEqual(path.read_text(encoding='utf-8'), before)
            with self.assertRaises(ValueError):
                subject.dump_json(str(path), {})

    def test_generate_bad_image_creates_no_output(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / 'missing'
            with self.assertRaisesRegex(ValueError, 'SHA-256'):
                subject.generate(b'x', out)
            self.assertFalse(out.exists())
            with self.assertRaises(ValueError):
                subject.generate(bytearray(b'x'), out)
            self.assertFalse(out.exists())


if __name__ == '__main__':
    unittest.main()
