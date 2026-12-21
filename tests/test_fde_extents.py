import hashlib
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from fde_extents import (eh_frame_records, fde_extents, generate, is_int3_fill,
                         parse_cie, pcrel, sdata4, sleb, uleb)

TEXT, HDR, FRAME, EXCEPT = 0x1000, 0x2000, 0x3000, 0x4000
OFFSET = {TEXT: 0x400, HDR: 0x500, FRAME: 0x600, EXCEPT: 0x700}
SHOFF = 0x800
# (start, size, lsda, cie): one int3 gap at 0x1010 and one non-int3 gap at 0x1030.
FUNCTIONS = [(0x1000, 0x10, None, 'zR'), (0x1020, 0x10, 0x4000, 'zPLR'), (0x1038, 0x8, None, 'zR')]


def sdata4(value):
    return struct.pack('<i', value)


def build(functions=FUNCTIONS):
    """Build a minimal ELF64-LE image with the encodings observed in the captured nodes."""
    frame, layout = bytearray(), {'cie': {}, 'fde': []}

    def record(make_body):
        start = len(frame)
        body = make_body(FRAME + start + 4)
        body += b'\0' * (-len(body) % 4)  # DW_CFA_nop padding
        frame.extend(struct.pack('<I', len(body)) + body)
        return start

    def cie(augmentation):
        def body(va):
            head = struct.pack('<I', 0) + b'\1' + augmentation.encode() + b'\0' + bytes([1, 0x78, 16])
            if augmentation == 'zR':
                return head + b'\1\x1b'
            slot = va + len(head) + 2
            return head + b'\7\x9b' + sdata4(0x4008 - slot) + b'\x1b\x1b'
        return body

    for augmentation in ['zR', 'zPLR']:
        start = record(cie(augmentation))
        layout['cie'][augmentation] = start
    for start_va, size, lsda, augmentation in functions:
        cie_va = FRAME + layout['cie'][augmentation]

        def body(va, start_va=start_va, size=size, lsda=lsda, augmentation=augmentation, cie_va=cie_va):
            out = struct.pack('<I', va - cie_va) + sdata4(start_va - (va + 4)) + struct.pack('<I', size)
            if augmentation == 'zR':
                return out + b'\0'
            return out + b'\4' + (sdata4(0) if lsda is None else sdata4(lsda - (va + 13)))
        layout['fde'].append(record(body))
    frame.extend(b'\0' * 4)

    rows = sorted((f[0], FRAME + off) for f, off in zip(functions, layout['fde']))
    header = bytes([1, 0x1b, 3, 0x3b]) + sdata4(FRAME - (HDR + 4)) + struct.pack('<I', len(rows))
    for start_va, fde_va in rows:
        header += sdata4(start_va - HDR) + sdata4(fde_va - HDR)

    data = bytearray(SHOFF + 6 * 64)
    data[:6] = b'\x7fELF\x02\x01'
    struct.pack_into('<Q', data, 40, SHOFF)
    struct.pack_into('<HHH', data, 58, 64, 6, 1)
    names = b'\0.shstrtab\0.text\0.eh_frame_hdr\0.eh_frame\0.gcc_except_table\0'
    data[64:64 + len(names)] = names
    text = bytearray(b'\xcc' * 0x40)
    text[0x30:0x38] = b'\x90' * 8
    data[OFFSET[TEXT]:OFFSET[TEXT] + 0x40] = text
    data[OFFSET[HDR]:OFFSET[HDR] + len(header)] = header
    data[OFFSET[FRAME]:OFFSET[FRAME] + len(frame)] = frame
    table = [(0, 0, 0, 0, 0, 0), (names.index(b'.shstrtab'), 3, 0, 0, 64, len(names)),
             (names.index(b'.text'), 1, 6, TEXT, OFFSET[TEXT], 0x40),
             (names.index(b'.eh_frame_hdr'), 1, 2, HDR, OFFSET[HDR], len(header)),
             (names.index(b'.eh_frame\0'), 1, 2, FRAME, OFFSET[FRAME], len(frame)),
             (names.index(b'.gcc_except_table'), 1, 2, EXCEPT, OFFSET[EXCEPT], 0x10)]
    for index, row in enumerate(table):
        struct.pack_into('<IIQQQQIIQQ', data, SHOFF + index * 64, *row, 0, 0, 1, 0)
    layout['frame_size_field'] = SHOFF + 4 * 64 + 32
    # Keep the fixture mutable for corruption tests. Freeze each completed
    # image at the parser boundary, which requires exact bytes.
    return data, layout


class FdeExtentTests(unittest.TestCase):
    def test_decodes_extents_lsda_and_gaps(self):
        data, _ = build()
        summary, ordered, gaps = fde_extents(bytes(data))
        self.assertEqual([(f['start'], f['end'], f['lsda']) for f in ordered],
                         [(0x1000, 0x1010, None), (0x1020, 0x1030, 0x4000), (0x1038, 0x1040, None)])
        self.assertEqual([(g['start'], g['end'], g['int3_only']) for g in gaps],
                         [(0x1010, 0x1020, True), (0x1030, 0x1038, False)])
        self.assertEqual(summary['cie_augmentations'], {'zPLR': 1, 'zR': 1})
        self.assertEqual((summary['fde_records'], summary['unwind_table_entries'], summary['with_lsda']), (3, 3, 1))
        self.assertEqual(summary['unwind_start_differs_from_fde_start'], 0)
        self.assertEqual(summary['fde_records_not_in_unwind_table'], 0)
        self.assertEqual(summary['end_equals_next_index_upper_bound'], 1)
        self.assertEqual(summary['same_section_gaps'],
                         {'int3_only_gaps': 1, 'int3_only_bytes': 16, 'other_bytes_gaps': 1, 'other_bytes_bytes': 8})
        self.assertEqual(summary['executable_sections']['.text'],
                         {'section_bytes': 64, 'fde_covered_bytes': 40, 'bytes_before_first_fde': 0, 'bytes_after_last_fde': 0})

    def test_nested_extents_leave_no_false_gap(self):
        # Reported in review of PR #2: the first extent covers the whole section.
        functions = [(0x1000, 0x40, None, 'zR'), (0x1020, 8, None, 'zR'), (0x1038, 8, None, 'zR')]
        summary, _, gaps = fde_extents(bytes(build(functions)[0]))
        self.assertEqual(gaps, [])
        self.assertEqual(summary['starts_inside_earlier_extent'], 2)
        self.assertEqual(summary['executable_sections']['.text'],
                         {'section_bytes': 64, 'fde_covered_bytes': 64, 'bytes_before_first_fde': 0, 'bytes_after_last_fde': 0})

    def test_gap_and_tail_measured_from_running_end(self):
        # A nested extent ends before its parent; the gap and tail start at the parent's end.
        functions = [(0x1000, 0x18, None, 'zR'), (0x1004, 4, None, 'zR'), (0x1020, 0x10, None, 'zR')]
        summary, _, gaps = fde_extents(bytes(build(functions)[0]))
        self.assertEqual([(g['start'], g['end']) for g in gaps], [(0x1018, 0x1020)])
        self.assertEqual(summary['executable_sections']['.text']['fde_covered_bytes'], 0x28)
        self.assertEqual(summary['executable_sections']['.text']['bytes_after_last_fde'], 0x10)

    def test_zero_lsda_is_null_not_a_pointer(self):
        functions = [FUNCTIONS[0], (0x1020, 0x10, None, 'zPLR'), FUNCTIONS[2]]
        summary, ordered, _ = fde_extents(bytes(build(functions)[0]))
        self.assertIsNone(ordered[1]['lsda'])
        self.assertEqual(summary['with_lsda'], 0)

    def test_rejects_length_four_cie(self):
        # A CIE record must contain its version byte; the old reader took the
        # first byte of the next record and reported an augmentation error.
        data, layout = build()
        struct.pack_into('<I', data, OFFSET[FRAME] + layout['cie']['zR'], 4)
        with self.assertRaisesRegex(ValueError, 'Truncated CIE record'):
            eh_frame_records(bytes(data))

    def test_rejects_negative_range(self):
        data, layout = build()
        struct.pack_into('<i', data, OFFSET[FRAME] + layout['fde'][0] + 12, -16)
        with self.assertRaises(ValueError): eh_frame_records(bytes(data))

    def test_counts_overlap_instead_of_hiding_it(self):
        data, layout = build()
        struct.pack_into('<I', data, OFFSET[FRAME] + layout['fde'][0] + 12, 0x28)  # first range now ends at 0x1028
        summary, _, gaps = fde_extents(bytes(data))
        self.assertEqual(summary['starts_inside_earlier_extent'], 1)
        self.assertEqual(summary['executable_sections']['.text']['fde_covered_bytes'], 0x38)  # union, not the 0x40 sum
        self.assertEqual([(g['start'], g['end']) for g in gaps], [(0x1030, 0x1038)])

    def test_counts_table_start_that_differs_from_fde(self):
        data, layout = build()
        start_field = OFFSET[HDR] + 12
        struct.pack_into('<i', data, start_field, 0x1004 - HDR)
        self.assertEqual(fde_extents(bytes(data))[0]['unwind_start_differs_from_fde_start'], 1)

    def test_counts_fde_missing_from_table(self):
        data, _ = build()
        struct.pack_into('<I', data, OFFSET[HDR] + 8, 2)
        self.assertEqual(fde_extents(bytes(data))[0]['fde_records_not_in_unwind_table'], 1)

    def test_rejects_table_entry_that_is_not_an_fde(self):
        data, _ = build()
        field = OFFSET[HDR] + 16
        struct.pack_into('<i', data, field, struct.unpack_from('<i', data, field)[0] + 4)
        with self.assertRaises(ValueError): fde_extents(bytes(data))

    def test_rejects_unsupported_pointer_encoding(self):
        data, layout = build()
        data[OFFSET[FRAME] + layout['cie']['zR'] + 16] = 0x03  # R: udata4 instead of pcrel|sdata4
        with self.assertRaises(ValueError): eh_frame_records(bytes(data))

    def test_rejects_unsupported_augmentation(self):
        data, layout = build()
        data[OFFSET[FRAME] + layout['cie']['zR'] + 10] = ord('X')
        with self.assertRaises(ValueError): eh_frame_records(bytes(data))

    def test_rejects_duplicate_augmentation_characters(self):
        # Each augmentation character names one CIE field; a repeat (zRR)
        # is not an observed encoding and must fail closed like 'X' above,
        # instead of consuming a second FDE-encoding byte.
        record = (struct.pack('<I', 0) + b'\1zRR\0' + bytes([1, 0x78, 16])
                  + b'\2\x1b\x1b')
        with self.assertRaisesRegex(ValueError, 'Unsupported CIE augmentation'):
            parse_cie(record, 0, 4, len(record), FRAME, 0)

    def test_rejects_64_bit_record(self):
        data, layout = build()
        struct.pack_into('<I', data, OFFSET[FRAME] + layout['fde'][0], 0xffffffff)
        with self.assertRaises(ValueError): eh_frame_records(bytes(data))

    def test_rejects_bad_cie_pointer(self):
        data, layout = build()
        struct.pack_into('<I', data, OFFSET[FRAME] + layout['fde'][0] + 4, 2)
        with self.assertRaises(ValueError): eh_frame_records(bytes(data))

    def test_rejects_augmentation_length_mismatch(self):
        data, layout = build()
        data[OFFSET[FRAME] + layout['fde'][1] + 16] = 3
        with self.assertRaises(ValueError): eh_frame_records(bytes(data))

    def test_rejects_missing_terminator(self):
        data, layout = build()
        size = struct.unpack_from('<Q', data, layout['frame_size_field'])[0]
        struct.pack_into('<Q', data, layout['frame_size_field'], size - 4)
        with self.assertRaises(ValueError): eh_frame_records(bytes(data))

    def test_rejects_bytes_after_terminator(self):
        data, layout = build()
        size = struct.unpack_from('<Q', data, layout['frame_size_field'])[0]
        struct.pack_into('<Q', data, layout['frame_size_field'], size + 4)
        data[OFFSET[FRAME] + size] = 1
        with self.assertRaises(ValueError): eh_frame_records(bytes(data))

    def test_rejects_fde_in_executable_nobits_section(self):
        # SHT_NOBITS has no file contents: an FDE there must not be assigned
        # to it and have its gaps classified from unrelated bytes at sh_offset.
        functions = FUNCTIONS + [(0x4000, 4, None, 'zR'), (0x400c, 4, None, 'zR')]
        data, _ = build(functions)
        struct.pack_into('<I', data, OFFSET[HDR] + 8, len(FUNCTIONS))  # index only .text FDEs
        header = SHOFF + 5 * 64  # .gcc_except_table section header
        struct.pack_into('<I', data, header + 4, 8)   # SHT_NOBITS
        struct.pack_into('<Q', data, header + 8, 6)   # SHF_ALLOC | SHF_EXECINSTR
        data[OFFSET[EXCEPT]:OFFSET[EXCEPT] + 0x10] = b'\xcc' * 0x10
        with self.assertRaisesRegex(ValueError, 'FDE start outside executable sections'):
            fde_extents(bytes(data))

    def test_rejects_fde_start_outside_address_space(self):
        # A pcrel start below zero is not an address; it must fail here,
        # not be carried into extent rows as a negative start_va.
        data, layout = build()
        field = OFFSET[FRAME] + layout['fde'][0] + 8
        struct.pack_into('<i', data, field, -8 - (FRAME + layout['fde'][0] + 8))
        with self.assertRaisesRegex(ValueError, 'FDE start outside address space'):
            eh_frame_records(bytes(data))

    def test_rejects_lsda_outside_address_space(self):
        data, layout = build()
        field = OFFSET[FRAME] + layout['fde'][1] + 17
        struct.pack_into('<i', data, field, -5 - (FRAME + layout['fde'][1] + 17))
        with self.assertRaisesRegex(ValueError, 'LSDA pointer outside address space'):
            eh_frame_records(bytes(data))

    def test_rejects_personality_slot_outside_address_space(self):
        data, layout = build()
        field = OFFSET[FRAME] + layout['cie']['zPLR'] + 19
        struct.pack_into('<i', data, field, -8 - (FRAME + layout['cie']['zPLR'] + 19))
        with self.assertRaisesRegex(ValueError, 'Personality slot outside address space'):
            eh_frame_records(bytes(data))

    def test_rejects_note_eh_frame_section(self):
        # .eh_frame must be the loaded PROGBITS unwind image, as
        # elf_index requires; a NOTE section of that name is not it.
        data, _ = build()
        struct.pack_into('<I', data, SHOFF + 4 * 64 + 4, 7)  # SHT_NOTE
        with self.assertRaisesRegex(ValueError, 'No .eh_frame contents'):
            eh_frame_records(bytes(data))

    def test_rejects_non_alloc_eh_frame_section(self):
        data, _ = build()
        struct.pack_into('<Q', data, SHOFF + 4 * 64 + 8, 0)  # no SHF_ALLOC
        with self.assertRaisesRegex(ValueError, 'No .eh_frame contents'):
            eh_frame_records(bytes(data))

    def test_rejects_header_frame_pointer_mismatch(self):
        data, _ = build()
        struct.pack_into('<i', data, OFFSET[HDR] + 4, FRAME + 4 - (HDR + 4))
        with self.assertRaises(ValueError): fde_extents(bytes(data))


class ExactOperandTests(unittest.TestCase):
    def test_leb_and_sdata4_operands_are_exact(self):
        self.assertEqual(uleb(b'\xe5\x8e\x26', 0, 3), (624485, 3))
        self.assertEqual(sleb(b'\x7f', 0, 1), (-1, 1))
        self.assertEqual(sdata4(struct.pack('<i', -5), 0, 4), (-5, 4))
        # A bytearray/list spelling parsed as the captured image,
        # False read as offset 0, and a window end past the input
        # read off the end (IndexError/struct.error) instead of
        # failing closed with ValueError.
        for fn in (lambda: uleb(bytearray(b'\x01'), 0, 1),
                   lambda: uleb([1], 0, 1),
                   lambda: uleb(b'\x01', False, 1),
                   lambda: uleb(b'\x01', 0, True),
                   lambda: uleb(b'\x80', 0, 10),
                   lambda: sleb(b'\x80', 0, 10),
                   lambda: sdata4(b'\x01\x00', 0, 10),
                   lambda: uleb(b'\x01', -1, 1),
                   lambda: uleb(b'\x01', 1, 0),
                   lambda: pcrel(struct.pack('<i', 4), 0, 4, True, 0),
                   lambda: pcrel(struct.pack('<i', 4), 0, 4, 0x1000, False)):
            with self.assertRaises(ValueError):
                fn()

    def test_parse_cie_operands_are_exact(self):
        record = (struct.pack('<I', 0) + b'\1zR\0' + bytes([1, 0x78, 16])
                  + b'\1\x1b')
        self.assertEqual(parse_cie(record, 0, 4, len(record), FRAME, 0)['va'],
                         FRAME)
        for args in ((bytearray(record), 0, 4, len(record), FRAME, 0),
                     (record, 0, 4, len(record), True, 0),
                     (record, 0, -1, len(record), FRAME, 0),
                     (record, 0, 4, len(record) + 1, FRAME, 0)):
            with self.assertRaises(ValueError):
                parse_cie(*args)

    def test_eh_frame_records_reads_supplied_sections_exactly(self):
        data, _ = build()
        frame = {'name': '.eh_frame', 'type': 1, 'flags': 2, 'address': FRAME,
                 'offset': OFFSET[FRAME], 'size': SHOFF - OFFSET[FRAME]}
        cies, fdes = eh_frame_records(bytes(data), [frame])
        self.assertEqual(len(fdes), 3)
        # An explicit empty list was silently replaced by the parsed
        # section table; a bytearray image and a bool section type
        # (True == SHT_PROGBITS) parsed as the real thing.
        class Name(str):
            pass
        for args in ((bytes(data), []),
                     (bytes(data), (frame,)),
                     (bytearray(data), [frame]),
                     (bytes(data), [dict(frame, type=True)]),
                     (bytes(data), [dict(frame, flags=True)]),
                     (bytes(data), [{Name('name'): '.eh_frame'}]),
                     (bytes(data), [dict(frame, name=Name('.eh_frame'))]),
                     (bytes(data), [dict(frame, size=len(data))])):
            with self.assertRaises(ValueError):
                eh_frame_records(*args)

    def test_is_int3_fill_operands_are_exact(self):
        section = {'offset': 0, 'address': 0x1000}
        self.assertTrue(is_int3_fill(b'\xcc\xcc', section, 0x1000, 0x1002))
        self.assertFalse(is_int3_fill(b'\xcc\x90', section, 0x1000, 0x1002))
        for args in ((bytearray(b'\xcc'), section, 0x1000, 0x1001),
                     (b'\xcc', section, True, 0x1001),
                     (b'\xcc', dict(section, offset=False), 0x1000, 0x1001),
                     (b'\xcc', section, 0x1001, 0x1000),
                     (b'\xcc', section, 0x1000, 0x1010)):
            with self.assertRaises(ValueError):
                is_int3_fill(*args)


class GenerateTests(unittest.TestCase):
    def write_binary(self, directory, name='hl-node'):
        data, _ = build()
        binary = Path(directory) / name
        binary.write_bytes(bytes(data))
        return binary, bytes(data)

    def test_dotted_prefixes_write_distinct_outputs(self):
        # with_suffix dropped a dotted prefix's last component, so the
        # 'a.b' and 'a.c' evidence sets overwrote each other.
        with tempfile.TemporaryDirectory() as directory:
            binary, _ = self.write_binary(directory)
            generate(binary, Path(directory) / 'a.b', expected_count=3)
            generate(binary, Path(directory) / 'a.c', expected_count=3)
            for name in ('a.b.tsv', 'a.b-gaps.tsv', 'a.b.json', 'a.c.tsv', 'a.c-gaps.tsv', 'a.c.json'):
                self.assertTrue((Path(directory) / name).is_file(), name)

    def test_prefix_naming_the_binary_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            binary, data = self.write_binary(directory, 'node.tsv')
            with self.assertRaisesRegex(ValueError, 'overwrite the binary'):
                generate(binary, Path(directory) / 'node')
            self.assertEqual(binary.read_bytes(), data)

    def test_bool_artifact_size_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            binary, data = self.write_binary(directory)
            expected = {'size': True, 'sha256': hashlib.sha256(data).hexdigest()}
            with self.assertRaisesRegex(ValueError, 'Invalid expected artifact identity'):
                generate(binary, Path(directory) / 'out', expected_artifact=expected)

    def test_malformed_artifact_identity_is_a_value_error(self):
        with tempfile.TemporaryDirectory() as directory:
            binary, _ = self.write_binary(directory)
            with self.assertRaisesRegex(ValueError, 'Invalid expected artifact identity'):
                generate(binary, Path(directory) / 'out', expected_artifact={'size': 1})


if __name__ == '__main__':
    unittest.main()
