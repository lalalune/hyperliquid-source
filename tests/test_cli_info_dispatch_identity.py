"""Identity controls for the cli_info_dispatch ELF/DWARF/evidence reader.

The section table, the literal counter, the CIE/FDE stream and the packet
evidence used to be read by ad-hoc code that skipped whatever it missed: a
128-byte section-header stride, a section running past EOF, a non-allocated
or SHT_NOBITS ".text", an ambiguously overlapping VA mapping, a literal
whose NUL sat outside its section, overlong or >64-bit LEB128, a CIE of
version 99 or with an unknown/duplicate augmentation letter (its FDE
encoding silently read as absolute), a personality pointer of unknown
format, trailing garbage after the .eh_frame terminator, an FDE
augmentation length overrunning its record, a negative decoded address,
and evidence where True attested 1, 1.0 attested 1, and duplicate JSON
keys resolved last-key-wins. Canonical synthetic ELF/DWARF is the positive
control throughout; nothing executes a captured binary.
"""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import cli_info_dispatch as m

REQUIRED = [('.text', 1, 0x6, 0x1000, 512, 16),
            ('.rodata', 1, 0x2, 0x2000, 528, 16),
            ('.eh_frame', 1, 0x2, 0x3000, 544, 16)]


def elf(sections, shentsize=64):
    names = b'\x00'
    offsets = {}
    for name, *_ in sections:
        if name and name not in offsets:
            offsets[name] = len(names)
            names += name.encode() + b'\x00'
    if '.shstrtab' not in offsets:
        offsets['.shstrtab'] = len(names)
        names += b'.shstrtab\x00'
    shoff = (64 + len(names) + 7) & ~7
    all_sections = [('', 0, 0, 0, 0, 0)] + list(sections) + [
        ('.shstrtab', 3, 0, 0, 64, len(names))]
    total = max([shoff + shentsize * len(all_sections)]
                + [s[4] + s[5] for s in sections] + [256])
    data = bytearray(total)
    data[0:4] = b'\x7fELF'
    data[4] = 2
    data[5] = 1
    data[6] = 1
    struct.pack_into('<HH', data, 16, 3, 62)
    struct.pack_into('<Q', data, 0x28, shoff)
    struct.pack_into('<HHH', data, 0x3A, shentsize, len(all_sections),
                     len(all_sections) - 1)
    data[64:64 + len(names)] = names
    for index, (name, sh_type, flags, addr, offset, size) in enumerate(all_sections):
        struct.pack_into('<IIQQQQIIQQ', data, shoff + index * shentsize,
                         offsets.get(name, 0), sh_type, flags, addr, offset,
                         size, 0, 0, 1, 0)
    return bytes(data)


def cie(version=1, augmentation=b'zR', rest=b'\x01\x78\x10\x01\x1b'):
    return bytes([version]) + augmentation + b'\x00' + rest


def record(body):
    return struct.pack('<I', len(body)) + body


CIE_RECORD = record(struct.pack('<I', 0) + cie())
_ADDRESS_POS = len(CIE_RECORD) + 8
FDE_RECORD = record(struct.pack('<I', len(CIE_RECORD) + 4)
                    + struct.pack('<i', 0x1000 - (0x3000 + _ADDRESS_POS))
                    + struct.pack('<i', 0x100) + b'\x00')


def fdes(blob):
    return m.parse_fdes(blob, {'offset': 0, 'addr': 0x3000, 'size': len(blob)})


class SectionIdentityTests(unittest.TestCase):
    def test_canonical_sections_parse(self):
        sections = m.parse_sections(elf(REQUIRED))
        self.assertEqual(sections['.text']['addr'], 0x1000)
        self.assertEqual(m.allocated_section(sections, '.rodata')['offset'], 528)
        self.assertEqual(m.section_offset(sections, 0x2004), 532)

    def test_nobits_section_may_extend_past_eof(self):
        sections = m.parse_sections(elf(REQUIRED + [('.bss', 8, 0x3, 0x4000, 560, 4096)]))
        self.assertEqual(sections['.bss']['size'], 4096)
        with self.assertRaises(AssertionError):
            m.allocated_section(sections, '.bss')

    def test_malformed_section_tables_are_rejected(self):
        good = elf(REQUIRED)
        shoff = struct.unpack_from('<Q', good, 0x28)[0]
        cases = [elf(REQUIRED, shentsize=128),
                 elf(REQUIRED + [('.foo', 1, 0x2, 0x4000, 560, 8),
                                 ('.foo', 1, 0x2, 0x5000, 568, 8)]),
                 elf(REQUIRED[:2]),                      # missing .eh_frame
                 b'\x7fELF\x02\x01xxxx',                 # truncated header
                 good[:shoff + 10]]                      # truncated table
        beyond = bytearray(good)
        struct.pack_into('<Q', beyond, shoff + 64 + 32, 10 ** 6)
        cases.append(bytes(beyond))                     # .text past EOF
        bad_name = bytearray(good)
        struct.pack_into('<I', bad_name, shoff + 64, 0xFFFF)
        cases.append(bytes(bad_name))                   # name outside strtab
        for blob in cases:
            with self.assertRaises(AssertionError):
                m.parse_sections(blob)

    def test_unnamed_section_after_the_null_section_is_rejected(self):
        # An allocated section with an empty name overlapping .text used
        # to be dropped behind the null section's '' entry, so the
        # ambiguous mapping never reached section_offset.
        blob = elf(REQUIRED + [('', 1, 0x2, 0x1000, 900, 16)])
        with self.assertRaises(AssertionError):
            m.parse_sections(blob)
        # The canonical table (only the null section unnamed) still parses.
        self.assertEqual(m.parse_sections(elf(REQUIRED))['.text']['addr'], 0x1000)

    def test_allocated_and_mapping_identity(self):
        sections = m.parse_sections(elf(
            [('.text', 1, 0x0, 0x1000, 512, 16)] + REQUIRED[1:]))
        with self.assertRaises(AssertionError):         # .text not allocated
            m.allocated_section(sections, '.text')
        ambiguous = {'.a': {'type': 1, 'flags': 2, 'addr': 0x1000, 'offset': 512, 'size': 16},
                     '.b': {'type': 1, 'flags': 2, 'addr': 0x1000, 'offset': 900, 'size': 16}}
        with self.assertRaises(AssertionError):
            m.section_offset(ambiguous, 0x1004)
        alias = dict(ambiguous)
        alias['.b'] = dict(ambiguous['.a'])             # same mapping is fine
        self.assertEqual(m.section_offset(alias, 0x1004), 516)

    def test_literal_count_stays_inside_its_section(self):
        data = b'xx\x00info\x00yy'
        self.assertEqual(m.count_literals(data, {'offset': 3, 'size': 5}, b'info'), 1)
        # NUL terminator outside the section does not attest the literal.
        self.assertEqual(m.count_literals(data, {'offset': 3, 'size': 4}, b'info'), 0)
        with self.assertRaises(AssertionError):
            m.count_literals(data, {'offset': 3, 'size': 5}, b'')
        with self.assertRaises(AssertionError):
            m.count_literals(data, {'offset': 3, 'size': 99}, b'info')


class DwarfIdentityTests(unittest.TestCase):
    def test_canonical_stream_parses_with_zero_padding(self):
        blob = CIE_RECORD + FDE_RECORD + struct.pack('<I', 0) + b'\x00' * 8
        self.assertEqual(fdes(blob), [(0x1000, 0x1100)])
        self.assertEqual(m.parse_cie(cie(), 0, len(cie()), 0x3000, 0),
                         {'encoding': 0x1B, 'has_length': True})
        # Personality augmentation with the usual indirect pcrel pointer.
        body = cie(augmentation=b'zPLR',
                   rest=b'\x01\x78\x10\x07\x9b\x00\x00\x00\x00\x9b\x1b')
        self.assertEqual(m.parse_cie(body, 0, len(body), 0x3000, 0)['encoding'], 0x1B)

    def test_leb_spellings_are_canonical_and_bounded(self):
        self.assertEqual(m.read_uleb(b'\xe5\x8e\x26', 0, 3), (624485, 3))
        self.assertEqual(m.read_sleb(b'\x9b\xf1\x59', 0, 3), (-624485, 3))
        for reader, blob in [(m.read_uleb, b'\x80\x00'), (m.read_sleb, b'\x80\x00'),
                             (m.read_uleb, b'\xff' * 10 + b'\x7f'),
                             (m.read_sleb, b'\xff' * 10 + b'\x7f'),
                             (m.read_uleb, b'\x80'), (m.read_sleb, b'\x80')]:
            with self.assertRaises(AssertionError):
                reader(blob, 0, len(blob))

    def test_malformed_cies_are_rejected(self):
        cases = [
            bytes([99]) + b'zR\x00\x08\x00\x01\x78\x10\x01\x1b',  # version 99
            cie(augmentation=b'zXR', rest=b'\x01\x78\x10\x02\x1b\x00'),
            cie(augmentation=b'R'),                                # no z length
            cie(augmentation=b'zRR', rest=b'\x01\x78\x10\x02\x1b\x00'),
            cie(augmentation=b'zP', rest=b'\x01\x78\x10\x01\x0f'),  # bad P format
            cie(rest=b'\x01\x78\x10\x01'),                         # R byte missing
            cie(rest=b'\x01\x78\x10\x00\x1b'),                     # R past aug data
            cie(rest=b'\x01\x78\x10\x02\x1b\x00'),                 # aug not exact
            cie(rest=b'\x00\x78\x10\x01\x1b'),                     # code_align 0
            cie(augmentation=b'z\xff'),
        ]
        for body in cases:
            with self.assertRaises(AssertionError):
                m.parse_cie(body, 0, len(body), 0x3000, 0)

    def test_malformed_fde_streams_are_rejected(self):
        aug_overrun = record(struct.pack('<I', len(CIE_RECORD) + 4)
                             + struct.pack('<i', 0x1000 - (0x3000 + _ADDRESS_POS))
                             + struct.pack('<i', 0x100) + b'\x7f')
        cases = [CIE_RECORD + FDE_RECORD + b'\x01\x02',            # trailing bytes
                 CIE_RECORD + FDE_RECORD + struct.pack('<I', 0) + b'GARBAGE!',
                 CIE_RECORD + struct.pack('<I', 2) + b'\x00\x00',  # tiny record
                 CIE_RECORD + struct.pack('<I', 0xFFFFFFFF) + b'\x01\x02',
                 CIE_RECORD + aug_overrun]
        for blob in cases:
            with self.assertRaises(AssertionError):
                fdes(blob)

    def test_decoded_addresses_stay_in_64_bits(self):
        self.assertEqual(m.decode_address(struct.pack('<Q', 0x1000), 0, 8, 0, 0x3000, 0),
                         (0x1000, 8))
        with self.assertRaises(AssertionError):
            m.decode_address(struct.pack('<q', -16), 0, 8, 0x0C, 0x3000, 0)
        with self.assertRaises(AssertionError):
            m.decode_range(struct.pack('<i', -1), 0, 4, 0x0B)


class EvidenceIdentityTests(unittest.TestCase):
    def test_exact_identity_not_python_equality(self):
        m.compare({'a': 1, 'b': True}, {'a': 1, 'b': True})
        for recorded in [{'a': True}, {'a': 1.0}, {'a': '1'}]:
            with self.assertRaises(AssertionError):
                m.compare(recorded, {'a': 1})

    def test_strict_evidence_reader(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'evidence.json'
            path.write_text('{"a": 1}', encoding='utf-8')
            self.assertEqual(m.load_evidence(path), {'a': 1})
            for text in ['{"a": 1, "a": 2}', '{"a": NaN}', '{"a": Infinity}', '[1]']:
                path.write_text(text, encoding='utf-8')
                with self.assertRaises(AssertionError):
                    m.load_evidence(path)


if __name__ == '__main__':
    unittest.main()
