#!/usr/bin/env python3
"""Validated-identity controls for the .eh_frame CIE census checker.

Synthetic ELF images only; the pinned target is not needed. A well-formed
image must derive the exact CIE/FDE census, and every malformed or
mismatched identity spelling must be refused instead of attesting it.
"""

import importlib.util
import struct
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / 'tools' / 'foundation_ehframe_cie_census.py'
NUL = bytes(1)
TEXT_VA = 0x10000
EH_VA = 0x20000


def load_checker():
    spec = importlib.util.spec_from_file_location(
        'foundation_ehframe_cie_census', CHECKER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def pad4(body):
    return body + bytes((-len(body)) % 4)


def cie_record(augmentation=b'zR', version=1, code_align=b'\x01',
               data_align=b'\x78', ra=b'\x10', aug_data=None, aug_len=None,
               encoding=0x1b):
    if aug_data is None:
        aug_data = bytes([encoding]) if b'R' in augmentation else b''
    body = struct.pack('<I', 0) + bytes([version]) + augmentation + NUL
    if version == 4:
        body += bytes([8, 0])
    body += code_align + data_align + ra
    if augmentation.startswith(b'z'):
        body += bytes([len(aug_data) if aug_len is None else aug_len])
        body += aug_data
    body += b'\x0c\x07\x08'          # DW_CFA instructions
    body = pad4(body)
    return struct.pack('<I', len(body)) + body


def cie2_record(**overrides):
    # zPLR: personality pcrel sdata4 -> 0x30000, LSDA 0x9b, FDE enc 0x1b.
    # The personality field sits at a fixed offset in this record, so the
    # stored displacement is chosen against the record's stream position
    # by the caller through `personality_disp`.
    disp = overrides.pop('personality_disp', 0)
    aug_data = overrides.pop(
        'aug_data', bytes([0x9b]) + struct.pack('<i', disp) + bytes([0x9b, 0x1b]))
    return cie_record(augmentation=b'zPLR', aug_data=aug_data, **overrides)


def fde_record(cie_off, pos, start, size, aug=b'\x00'):
    field_va = EH_VA + pos + 8
    body = struct.pack('<I', pos + 4 - cie_off)
    body += struct.pack('<i', start - field_va)
    body += struct.pack('<i', size)
    body += aug
    body = pad4(body)
    return struct.pack('<I', len(body)) + body


def eh_stream(cie1=None, cie2=None, fde1=None, tail=None):
    records = []
    pos = 0
    first = cie_record() if cie1 is None else cie1
    records.append(first)
    pos += len(first)
    for start, size in ((0x10010, 0x40), (0x10010, 0x20)):
        record = fde_record(0, pos, start, size)
        records.append(record)
        pos += len(record)
    cie2_off = pos
    if cie2 is None:
        # personality field VA = EH_VA + cie2_off + 4(len) + 4(id) + 1(ver)
        # + 5('zPLR\0') + 1 + 1 + 1 + 1(aug_len) + 1(enc) = +19
        disp = 0x30000 - (EH_VA + cie2_off + 19)
        second = cie2_record(personality_disp=disp)
    else:
        second = cie2
    records.append(second)
    pos += len(second)
    for start, size in ((0x10080, 0x30), (0x18000, 0x10)):
        record = fde_record(cie2_off, pos, start, size,
                            aug=b'\x04\x01\x02\x03\x04')
        records.append(record)
        pos += len(record)
    if fde1 is not None:
        records[1] = fde1
    records.append(struct.pack('<I', 0) + bytes(4) if tail is None else tail)
    return b''.join(records)


def build_image(eh=None):
    if eh is None:
        eh = eh_stream()
    names = [b'', b'.text', b'.eh_frame', b'.shstrtab']
    shstr = NUL
    name_off = []
    for name in names:
        if not name:
            name_off.append(0)
            continue
        name_off.append(len(shstr))
        shstr += name + NUL
    blobs = [b'', bytes(0x1000), eh, shstr]
    types = [0, 1, 1, 3]
    flags = [0, 0x6, 0x2, 0]
    aligns = [0, 16, 8, 1]
    addrs = [0, TEXT_VA, EH_VA, 0]
    offsets = [0, 0x1000, 0x2000, 0x3000]
    shoff = 0x4000
    image = bytearray(shoff + 4 * 64)
    image[0:16] = bytes([0x7f]) + b'ELF' + bytes([2, 1, 1, 0, 0]) + bytes(7)
    struct.pack_into('<HHI', image, 16, 3, 62, 1)
    struct.pack_into('<Q', image, 0x28, shoff)
    struct.pack_into('<HHHHHH', image, 52, 64, 56, 1, 64, 4, 3)
    for index, blob in enumerate(blobs):
        if blob:
            image[offsets[index]:offsets[index] + len(blob)] = blob
        struct.pack_into(
            '<IIQQQQIIQQ', image, shoff + index * 64,
            name_off[index], types[index], flags[index], addrs[index],
            offsets[index], len(blob), 0, 0, aligns[index], 0)
    meta = {'shoff': shoff, 'offsets': offsets, 'name_off': name_off,
            'eh_size': len(eh)}
    return bytes(image), meta


def mutate(data, offset, blob):
    image = bytearray(data)
    image[offset:offset + len(blob)] = blob
    return bytes(image)


class EhFrameCieIdentityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.checker = load_checker()
        cls.data, cls.meta = build_image()
        cls.eh = eh_stream()

    def derive(self, data, eh_size=None):
        checker = self.checker
        saved = (checker.EH_FRAME_VA, checker.EH_FRAME_SIZE,
                 checker.TEXT_VA, checker.TEXT_SIZE)
        checker.EH_FRAME_VA = EH_VA
        checker.EH_FRAME_SIZE = self.meta['eh_size'] if eh_size is None \
            else eh_size
        checker.TEXT_VA = TEXT_VA
        checker.TEXT_SIZE = 0x1000
        try:
            return checker.derive(data)
        finally:
            (checker.EH_FRAME_VA, checker.EH_FRAME_SIZE,
             checker.TEXT_VA, checker.TEXT_SIZE) = saved

    def rejects(self, fn):
        with self.assertRaises(self.checker.CheckError):
            fn()

    def test_synthetic_census_derives_exactly(self):
        report = self.derive(self.data)
        self.assertEqual(report['eh_frame']['cie_records'], 2)
        self.assertEqual(report['eh_frame']['fde_records'], 4)
        self.assertEqual(report['eh_frame']['va'], '0x20000')
        self.assertEqual(report['eh_frame']['file_offset'], '0x2000')
        self.assertEqual(
            report['eh_frame']['terminator_offset'],
            '0x%x' % (len(self.eh) - 8))
        first, second = report['cies']
        self.assertEqual(
            (first['version'], first['augmentation'], first['code_align'],
             first['data_align'], first['ra_register'],
             first['fde_encoding'], first['fde_count']),
            (1, 'zR', 1, -8, 16, '0x1b', 2))
        self.assertEqual(
            (second['augmentation'], second['fde_encoding'],
             second['lsda_encoding'], second['personality_encoding'],
             second['personality_va'], second['fde_count']),
            ('zPLR', '0x1b', '0x9b', '0x9b', '0x30000', 2))
        census = report['fde_census']
        self.assertEqual(census['record_count'], 4)
        self.assertEqual(census['distinct_start_va'], 3)
        self.assertEqual(census['duplicate_start_count'], 1)
        self.assertEqual(census['duplicate_starts_sample'], ['0x10010'])
        self.assertEqual(census['starts_in_text'], 3)
        self.assertEqual(census['starts_outside_text'], 1)
        self.assertEqual(census['extent_bytes_total'], 0xa0)
        self.assertEqual(census['overlapping_extent_count'], 1)
        self.assertEqual(census['lowest_start_va'], '0x10010')
        self.assertEqual(census['highest_start_va'], '0x18000')
        self.assertEqual(len(report['cie_identities']), 2)

    def test_exact_spellings_are_accepted(self):
        checker = self.checker
        # Extended section numbering.
        image = bytearray(self.data)
        struct.pack_into('<H', image, 60, 0)
        struct.pack_into('<H', image, 62, 0xffff)
        struct.pack_into('<Q', image, self.meta['shoff'] + 32, 4)
        struct.pack_into('<I', image, self.meta['shoff'] + 40, 3)
        self.derive(bytes(image))
        # CIE version 4 with the 64-bit flat address identity.
        cies, _fdes, _term = checker.parse_eh_frame(
            eh_stream(cie1=cie_record(version=4, ra=b'\x10')), EH_VA)
        self.assertEqual((cies[0]['version'], cies[0]['code_align'],
                          cies[0]['data_align'], cies[0]['ra_register']),
                         (4, 1, -8, 16))
        # Empty augmentation: FDE initial_location is an absolute pointer.
        cie = cie_record(augmentation=b'', aug_data=b'')
        body = struct.pack('<I', len(cie) + 4) + struct.pack('<Q', 0x10010)
        body += struct.pack('<I', 0x40)
        body = pad4(body)
        stream = cie + struct.pack('<I', len(body)) + body
        stream += struct.pack('<I', 0)
        _cies, fdes, terminator = checker.parse_eh_frame(stream, EH_VA)
        self.assertEqual([(f['start_va'], f['size']) for f in fdes],
                         [(0x10010, 0x40)])
        self.assertEqual(terminator, len(stream) - 4)
        # ULEB128 personality encoding really is a ULEB128.
        aug_data = bytes([0x01, 0x80, 0x80, 0x0c, 0x1b])  # P uleb 0x30000, R
        cie = cie_record(augmentation=b'zPR', aug_data=aug_data)
        fde = fde_record(0, len(cie), 0x10010, 0x40)
        cies, _fdes, _term = checker.parse_eh_frame(
            cie + fde + struct.pack('<I', 0), EH_VA)
        self.assertEqual(cies[0]['personality_va'], '0x30000')
        self.assertEqual(cies[0]['personality_encoding'], '0x01')

    def test_elf_identity_mutations_reject(self):
        cases = [
            mutate(self.data, 7, bytes([3])),                  # OSABI
            mutate(self.data, 9, bytes([1])),                  # padding
            mutate(self.data, 16, struct.pack('<H', 1)),       # ET_REL
            mutate(self.data, 18, struct.pack('<H', 183)),     # AArch64
            mutate(self.data, 20, struct.pack('<I', 2)),       # e_version
            mutate(self.data, 48, struct.pack('<I', 1)),       # e_flags
            mutate(self.data, 52, struct.pack('<H', 32)),      # e_ehsize
            mutate(self.data, 54, struct.pack('<H', 32)),      # e_phentsize
            bytearray(self.data),
            self.data[:40],
        ]
        for image in cases:
            with self.subTest(image=type(image).__name__):
                self.rejects(lambda image=image: self.derive(image))

    def test_section_identity_mutations_reject(self):
        shoff = self.meta['shoff']

        def section_field(index, field_offset, fmt, value):
            return mutate(self.data, shoff + index * 64 + field_offset,
                          struct.pack(fmt, value))

        cases = [
            section_field(2, 8, '<Q', 0x3),        # eh_frame writable
            section_field(2, 8, '<Q', 0x6),        # eh_frame executable
            section_field(2, 4, '<I', 8),          # eh_frame NOBITS
            section_field(2, 56, '<Q', 8),         # eh_frame entsize
            section_field(2, 40, '<I', 1),         # eh_frame stray link
            section_field(2, 44, '<I', 1),         # eh_frame stray info
            section_field(2, 48, '<Q', 3),         # eh_frame align not pow2
            section_field(1, 8, '<Q', 0x2),        # text not executable
            section_field(1, 8, '<Q', 0x7),        # text writable
            section_field(1, 4, '<I', 8),          # text NOBITS
            section_field(1, 56, '<Q', 8),         # text entsize
            section_field(1, 40, '<I', 2),         # text stray link
            section_field(1, 48, '<Q', 3),         # text align not pow2
            section_field(3, 4, '<I', 1),          # shstrtab typed progbits
            section_field(3, 8, '<Q', 0x2),        # shstrtab allocated
            section_field(3, 48, '<Q', 2),         # shstrtab align
            # duplicate name: shstrtab points at the .text name
            section_field(3, 0, '<I', self.meta['name_off'][1]),
            # non-ASCII section name byte in the shstrtab name
            mutate(self.data,
                   self.meta['offsets'][3] + self.meta['name_off'][3] + 1,
                   bytes([0xff])),
        ]
        for image in cases:
            with self.subTest():
                self.rejects(lambda image=image: self.derive(image))

    def test_cie_identity_mutations_reject(self):
        checker = self.checker
        variants = [
            eh_stream(cie1=cie_record(version=2)),
            eh_stream(cie1=cie_record(version=0)),
            eh_stream(cie1=cie_record(augmentation=b'eh', aug_data=b'')),
            eh_stream(cie1=cie_record(augmentation=b'zX', aug_data=b'\x1b')),
            eh_stream(cie1=cie_record(augmentation=b'zRR',
                                      aug_data=b'\x1b\x1b')),
            eh_stream(cie1=cie_record(augmentation=b'zR\xff')),
            eh_stream(cie1=cie_record(code_align=b'\x00')),
            eh_stream(cie1=cie_record(code_align=b'\x81\x00')),
            eh_stream(cie1=cie_record(data_align=b'\x00')),
            eh_stream(cie1=cie_record(data_align=b'\xf8\x7f')),
            eh_stream(cie1=cie_record(version=3, ra=b'\xac\x02')),
            eh_stream(cie1=cie_record(aug_len=5)),
            eh_stream(cie1=cie_record(aug_len=0)),
            eh_stream(cie1=cie_record(encoding=0x9b)),   # indirect FDE enc
            eh_stream(cie1=cie_record(encoding=0x2b)),   # textrel FDE enc
            eh_stream(cie1=cie_record(encoding=0x1d)),   # bad format nibble
            # LSDA encoding with a textrel application
            eh_stream(cie2=cie2_record(
                aug_data=bytes([0x9b]) + struct.pack('<i', 0)
                + bytes([0x2b, 0x1b]))),
            # personality value truncated inside the augmentation data
            cie_record(augmentation=b'zP', aug_data=b'\x9b\x01\x02')
            + struct.pack('<I', 0),
            bytearray(self.eh),
        ]
        for stream in variants:
            with self.subTest(stream=bytes(stream[:16]).hex()):
                self.rejects(lambda stream=stream:
                             checker.parse_eh_frame(stream, EH_VA))
        self.rejects(lambda: checker.parse_eh_frame(self.eh, True))
        self.rejects(lambda: checker.parse_eh_frame(self.eh, EH_VA + 2))

    def test_fde_and_stream_mutations_reject(self):
        checker = self.checker
        cie = cie_record()
        pos = len(cie)

        def stream_with(fde, tail=struct.pack('<I', 0)):
            return cie + fde + tail

        # Wrapping extent under an absolute-pointer FDE encoding.
        abs_cie = cie_record(encoding=0x00)
        wrap_body = struct.pack('<I', len(abs_cie) + 4)
        wrap_body += struct.pack('<Q', (1 << 64) - 8)
        wrap_body += struct.pack('<I', 0x20) + b'\x00'
        wrap_body = pad4(wrap_body)
        variants = [
            stream_with(fde_record(0, pos, 0, 0x40)),          # null start
            stream_with(fde_record(0, pos, 0x10010, 0)),       # empty extent
            stream_with(fde_record(0, pos, 0x10010, -1)),      # negative size
            stream_with(fde_record(0, pos, 0x10010, 0x40,
                                   aug=b'\x05\x01')),          # aug past end
            stream_with(fde_record(0, pos, 0x10010, 0x40,
                                   aug=b'\x80\x00')),          # non-canonical
            abs_cie + struct.pack('<I', len(wrap_body)) + wrap_body
            + struct.pack('<I', 0),
            eh_stream(tail=struct.pack('<I', 0) + b'\x01\x00\x00\x00'),
            eh_stream(tail=b'\x01\x02'),
            # record length not a whole number of 4-byte words
            mutate(self.eh, 0, struct.pack('<I', len(cie) - 4 + 2)),
        ]
        for stream in variants:
            with self.subTest(stream=stream[:16].hex()):
                self.rejects(lambda stream=stream:
                             checker.parse_eh_frame(stream, EH_VA))

    def test_packet_identity_mutations_reject(self):
        checker = self.checker
        derived = {'value': 1, 'nested': {'count': 2}, 'items': [1]}
        for recorded in ({'value': 1.0, 'nested': {'count': 2},
                          'items': [1]},
                         {'value': True, 'nested': {'count': 2},
                          'items': [1]},
                         {'value': '1', 'nested': {'count': 2},
                          'items': [1]},
                         {'value': 1, 'nested': {'count': 2}, 'items': [1],
                          'bogus': 3},
                         {'value': 1, 'nested': {'count': 2, 'bogus': 3},
                          'items': [1]},
                         {'value': 1, 'nested': {'count': 2},
                          'items': [True]}):
            with self.subTest(recorded=recorded):
                self.rejects(lambda recorded=recorded:
                             checker.compare(derived, recorded, ''))
        checker.compare(derived,
                        {'value': 1, 'nested': {'count': 2}, 'items': [1]},
                        '')
        self.rejects(lambda: checker.authenticate(
            True, checker.TARGET_SHA256))
        self.rejects(lambda: checker.authenticate(
            checker.TARGET_SIZE, checker.TARGET_SHA256.upper()))
        self.rejects(lambda: checker.authenticate(
            checker.TARGET_SIZE, checker.TARGET_SHA256 + '0'))
        with tempfile.TemporaryDirectory() as tmp:
            evidence = Path(tmp) / 'evidence.json'
            for text in ('{"a": 1, "a": 1}', '{"a": NaN}',
                         '{"a": Infinity}', '[1]', '"x"'):
                evidence.write_text(text, encoding='utf-8')
                with self.subTest(text=text):
                    self.rejects(lambda: checker.load_evidence(evidence))
            evidence.write_text('{"a": 1}', encoding='utf-8')
            self.assertEqual(checker.load_evidence(evidence), {'a': 1})


if __name__ == '__main__':
    unittest.main()
