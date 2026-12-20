#!/usr/bin/env python3
"""Validated-identity controls for the init/fini array census checker.

Synthetic ELF images only; the pinned target is not needed. A well-formed
image must derive the exact slot/frame census, and every malformed or
mismatched identity spelling must be refused instead of attesting it.
"""

import importlib.util
import struct
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / 'tools' / 'foundation_init_array_census.py'
NUL = bytes(1)
LF = chr(10)


def load_checker():
    spec = importlib.util.spec_from_file_location(
        'foundation_init_array_census', CHECKER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def pad4(body):
    return body + bytes((-len(body)) % 4)


def cie_record(augmentation=b'zR', encoding=0x1b, version=1, align=b'\x01'):
    aug_data = bytes([encoding]) if b'R' in augmentation else b''
    body = struct.pack('<I', 0) + bytes([version]) + augmentation + NUL
    body += align + b'\x78' + bytes([16])
    if augmentation.startswith(b'z'):
        body += bytes([len(aug_data)]) + aug_data
    body = pad4(body)
    return struct.pack('<I', len(body)) + body


def fde_record(cie_va, body_va, start, size, aug=b'\x00'):
    field_va = body_va + 4
    body = struct.pack('<I', body_va - cie_va)
    body += struct.pack('<i', start - field_va)
    body += struct.pack('<i', size)
    body += aug
    body = pad4(body)
    return struct.pack('<I', len(body)) + body


def eh_frame_bytes(**overrides):
    eh_va = overrides.get('eh_va', 0x5000)
    cie = cie_record(**overrides.get('cie', {}))
    first_body_va = eh_va + len(cie) + 4
    fde1 = fde_record(eh_va, first_body_va, 0x1110, 0x40,
                      overrides.get('fde1_aug', b'\x00'))
    second_body_va = eh_va + len(cie) + len(fde1) + 4
    fini_va = overrides.get('fini_va', 0x4010)
    fde2 = fde_record(eh_va, second_body_va,
                      overrides.get('fde2_start', fini_va),
                      overrides.get('fde2_size', 0x18))
    if overrides.get('duplicate_fde'):
        fde2 = fde_record(eh_va, second_body_va, 0x1110, 0x20)
    tail = overrides.get('tail', struct.pack('<I', 0) + bytes(4))
    return cie + fde1 + fde2 + tail


def build_image(eh=None, init_words=(0, 0), fini_word=0x1130):
    names = [b'', b'.rela.dyn', b'.init_array', b'.fini_array',
             b'.eh_frame', b'.shstrtab']
    shstr = NUL
    name_off = []
    for name in names:
        if not name:
            name_off.append(0)
            continue
        name_off.append(len(shstr))
        shstr += name + NUL
    rela_records = [
        (0x4000, 8, 0x1110),          # .init_array[0]
        (0x4008, 8, 0x1120),          # .init_array[1]
        (0x4010, 8, 0x1130),          # .fini_array[0]
        (0x9000, 8, 0x1140),          # elsewhere
        (0x9010, 37, 0x1150),         # non-RELATIVE, ignored
    ]
    rela = b''.join(struct.pack('<QQq', *record) for record in rela_records)
    init = struct.pack('<QQ', *init_words)
    fini = struct.pack('<Q', fini_word)
    if eh is None:
        eh = eh_frame_bytes()
    blobs = [b'', rela, init, fini, eh, shstr]
    types = [0, 4, 14, 15, 1, 3]
    flags = [0, 0x2, 0x200003, 0x3, 0x2, 0]
    entsizes = [0, 24, 0, 8, 0, 0]
    links = [0, 5, 0, 0, 0, 0]
    aligns = [0, 8, 8, 8, 8, 1]
    addrs = [0, 0x3000, 0x4000, 0x4010, 0x5000, 0]
    offsets = [0, 0x1000, 0x2000, 0x2010, 0x3000, 0x4000]
    shoff = 0x5000
    image = bytearray(shoff + 6 * 64)
    image[0:16] = bytes([0x7f]) + b'ELF' + bytes([2, 1, 1, 0, 0]) + bytes(7)
    struct.pack_into('<HHI', image, 16, 3, 62, 1)
    struct.pack_into('<Q', image, 0x28, shoff)
    struct.pack_into('<HHHHHH', image, 52, 64, 56, 1, 64, 6, 5)
    for index, blob in enumerate(blobs):
        if blob:
            image[offsets[index]:offsets[index] + len(blob)] = blob
        struct.pack_into(
            '<IIQQQQIIQQ', image, shoff + index * 64,
            name_off[index], types[index], flags[index], addrs[index],
            offsets[index], len(blob), links[index], 0, aligns[index],
            entsizes[index])
    meta = {'shoff': shoff, 'offsets': offsets, 'name_off': name_off,
            'rela_size': len(rela), 'eh_size': len(eh)}
    return bytes(image), meta


def mutate(data, offset, blob):
    image = bytearray(data)
    image[offset:offset + len(blob)] = blob
    return bytes(image)


class InitArrayIdentityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.checker = load_checker()
        cls.data, cls.meta = build_image()

    def pipeline(self, data):
        checker = self.checker
        sections = checker.section_table(checker.load_sections(data))
        relocations, count = checker.relative_relocations(
            data, sections['.rela.dyn'])
        init = checker.slot_records(
            data, sections['.init_array'], 14, relocations)
        fini = checker.slot_records(
            data, sections['.fini_array'], 15, relocations)
        _cies, frames = checker.parse_eh_frame(data, sections['.eh_frame'])
        return sections, relocations, count, init, fini, frames

    def rejects(self, fn):
        with self.assertRaises(AssertionError):
            fn()

    def test_synthetic_census_derives_exactly(self):
        _sections, relocations, count, init, fini, frames = \
            self.pipeline(self.data)
        self.assertEqual(count, 5)
        self.assertEqual(len(relocations), 4)
        self.assertEqual(
            self.checker.slot_lines('.init_array', init),
            ['slot .init_array[0] va=0x4000 word=0x0 relative=0x1110',
             'slot .init_array[1] va=0x4008 word=0x0 relative=0x1120'])
        self.assertEqual(
            self.checker.slot_lines('.fini_array', fini),
            ['slot .fini_array[0] va=0x4010 word=0x1130 relative=0x1130'])
        init_frames, init_covered = self.checker.frame_lines(
            '.init_array', init, frames)
        fini_frames, fini_covered = self.checker.frame_lines(
            '.fini_array', fini, frames)
        self.assertEqual((init_covered, fini_covered), (0, 1))
        self.assertIn('fde=none', init_frames[0])
        self.assertIn('fde=0x4010..0x4028', fini_frames[0])

    def test_extended_section_numbering_is_accepted(self):
        image = bytearray(self.data)
        struct.pack_into('<H', image, 60, 0)        # e_shnum
        struct.pack_into('<H', image, 62, 0xffff)   # e_shstrndx
        struct.pack_into('<Q', image, self.meta['shoff'] + 32, 6)
        struct.pack_into('<I', image, self.meta['shoff'] + 40, 5)
        self.pipeline(bytes(image))

    def test_elf_identity_mutations_reject(self):
        cases = [
            mutate(self.data, 7, bytes([3])),                 # OSABI
            mutate(self.data, 9, bytes([1])),                 # padding
            mutate(self.data, 16, struct.pack('<H', 1)),      # ET_REL
            mutate(self.data, 20, struct.pack('<I', 2)),      # e_version
            mutate(self.data, 48, struct.pack('<I', 1)),      # e_flags
            mutate(self.data, 52, struct.pack('<H', 32)),     # e_ehsize
            mutate(self.data, 54, struct.pack('<H', 32)),     # e_phentsize
            mutate(self.data, 58, struct.pack('<H', 32)),     # e_shentsize
            bytearray(self.data),
            self.data[:40],
        ]
        for image in cases:
            with self.subTest(image=type(image).__name__):
                self.rejects(lambda image=image: self.pipeline(image))

    def test_section_identity_mutations_reject(self):
        shoff = self.meta['shoff']

        def section_field(index, field_offset, fmt, value):
            return mutate(self.data, shoff + index * 64 + field_offset,
                          struct.pack(fmt, value))

        cases = [
            section_field(2, 8, '<Q', 0x2),       # init not writable
            section_field(2, 8, '<Q', 0x200007),  # init executable
            section_field(3, 4, '<I', 14),        # fini typed as init
            section_field(3, 56, '<Q', 16),       # fini entsize
            section_field(1, 40, '<I', 0),        # rela names no symtab
            section_field(1, 44, '<I', 1),        # rela stray info
            section_field(4, 4, '<I', 8),         # eh_frame NOBITS
            section_field(4, 8, '<Q', 0x3),       # eh_frame writable
            section_field(4, 56, '<Q', 8),        # eh_frame entsize
            section_field(2, 48, '<Q', 4),        # init addralign
            section_field(2, 16, '<Q', 0x4800),   # init addr incongruent
            section_field(2, 32, '<Q', 0),        # init empty
            section_field(5, 4, '<I', 1),         # shstrtab typed progbits
            # duplicate name: fini points at the .init_array name
            section_field(3, 0, '<I', self.meta['name_off'][2]),
            # unnamed non-null section
            section_field(3, 0, '<I', 0),
            # non-ASCII section name byte
            mutate(self.data,
                   self.meta['offsets'][5] + self.meta['name_off'][2] + 1,
                   bytes([0xff])),
        ]
        for image in cases:
            with self.subTest():
                self.rejects(lambda image=image: self.pipeline(image))

    def test_relocation_mutations_reject(self):
        rela_off = self.meta['offsets'][1]
        cases = [
            # RELATIVE naming a symbol
            mutate(self.data, rela_off + 8, struct.pack('<Q', (1 << 32) | 8)),
            # duplicate RELATIVE for .init_array[0]
            mutate(self.data, rela_off + 3 * 24,
                   struct.pack('<QQq', 0x4000, 8, 0x9990)),
            # null RELATIVE target
            mutate(self.data, rela_off + 16, struct.pack('<q', 0)),
            # unaligned RELATIVE target slot
            mutate(self.data, rela_off, struct.pack('<Q', 0x4004)),
        ]
        for image in cases:
            with self.subTest():
                self.rejects(lambda image=image: self.pipeline(image))

    def test_slot_mutations_reject(self):
        checker = self.checker
        sections, relocations, _c, _i, _f, _fr = self.pipeline(self.data)
        init_section = sections['.init_array']
        # stored word disagrees with its RELATIVE target
        bad_word, _meta = build_image(init_words=(0x2220, 0))
        self.rejects(lambda: self.pipeline(bad_word))
        # missing coverage
        missing = dict(relocations)
        del missing[0x4000]
        self.rejects(lambda: checker.slot_records(
            self.data, init_section, 14, missing))
        # two targets for one slot
        doubled = dict(relocations)
        doubled[0x4000] = [0x1110, 0x1120]
        self.rejects(lambda: checker.slot_records(
            self.data, init_section, 14, doubled))
        # bool target aliasing an address
        aliased = dict(relocations)
        aliased[0x4000] = [True]
        self.rejects(lambda: checker.slot_records(
            self.data, init_section, 14, aliased))
        # out-of-order records cannot spell the census lines
        _s, _r, _c, init, _f, _fr = self.pipeline(self.data)
        self.rejects(lambda: checker.slot_lines(
            '.init_array', list(reversed(init))))

    def test_indirect_personality_does_not_change_fde_encoding(self):
        prefix = b'\x01zPLR\x00\x01\x78\x10'
        for raw in ('9b11244b051b1b', '9b4d7d12051b1b'):
            data = prefix + b'\x07' + bytes.fromhex(raw)
            cie = self.checker._parse_cie(data, 0, len(data), 0x5000)
            self.assertEqual(cie['encoding'], 0x1b)
        for raw in ('9b11244b', '9a11244b051b1b', '9b11244b059b1b', '9b11244b051b9b'):
            fields = bytes.fromhex(raw)
            data = prefix + bytes([len(fields)]) + fields + bytes(8)
            with self.subTest(raw=raw), self.assertRaises(AssertionError):
                self.checker._parse_cie(data, 0, len(data), 0x5000)

    def test_eh_frame_mutations_reject(self):
        variants = [
            eh_frame_bytes(cie={'version': 2}),
            eh_frame_bytes(cie={'augmentation': b'eh'}),
            eh_frame_bytes(cie={'augmentation': b'zX'}),
            eh_frame_bytes(cie={'augmentation': b'zRR'}),
            eh_frame_bytes(cie={'encoding': 0x9b}),       # indirect
            eh_frame_bytes(cie={'align': b'\x81\x00'}),   # non-canonical LEB
            eh_frame_bytes(cie={'align': b'\x00'}),       # zero code align
            eh_frame_bytes(fde1_aug=b'\x05\x01'),         # aug past record
            eh_frame_bytes(fde2_size=0),
            eh_frame_bytes(fde2_start=0),
            eh_frame_bytes(duplicate_fde=True),
            eh_frame_bytes(tail=struct.pack('<I', 0) + b'\x01\x00\x00\x00'),
            eh_frame_bytes(tail=b'\x01\x02'),
            eh_frame_bytes(tail=b''),
        ]
        # The empty tail is a control: exact tiling without a terminator
        # still attests, so only the malformed variants must reject.
        for eh in variants[:-1]:
            image, _meta = build_image(eh=eh)
            with self.subTest(eh=eh[:16].hex()):
                self.rejects(lambda image=image: self.pipeline(image))
        image, _meta = build_image(eh=variants[-1])
        self.pipeline(image)

    def test_packet_identity_mutations_reject(self):
        checker = self.checker
        for alias in (1.0, True, '1'):
            mismatches = []
            checker.compare('evidence', {'value': alias}, {'value': 1},
                            mismatches)
            self.assertEqual(len(mismatches), 1)
        mismatches = []
        checker.compare('evidence', {'value': 1}, {'value': 1}, mismatches)
        self.assertEqual(mismatches, [])
        self.rejects(lambda: checker.hx(True))
        self.rejects(lambda: checker.hx(1.0))
        self.rejects(lambda: checker.hx(-1))
        self.rejects(lambda: checker.digest_lines([]))
        self.rejects(lambda: checker.digest_lines(['a' + LF + 'b']))
        self.rejects(lambda: checker._line_slot(
            'slot .init_array[00] va=0x0 word=0x0 relative=0x0'))
        lines = {
            'init_lines': ['slot .init_array[0] va=0x4000 word=0x0 relative=0x1110'],
            'fini_lines': ['slot .fini_array[0] va=0x4010 word=0x0 relative=0x1130'],
            'init_frames': ['frame .init_array[0] va=0x4000 fde=none'],
            'fini_frames': ['frame .fini_array[0] va=0x4010 fde=none'],
        }
        for bad in ({'observed_slot_lines': [1],
                     'observed_frame_lines': lines['init_frames']},
                    {'observed_slot_lines': lines['init_lines'] * 2,
                     'observed_frame_lines': lines['init_frames']}):
            mismatches = []
            checker.check_observed(bad, lines, mismatches)
            self.assertTrue(mismatches)
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp)
            good = {'excerpts': {'init-array.txt': 1, 'frames.txt': 1}}
            (packet / 'init-array.txt').write_text(
                lines['init_lines'][0] + LF, encoding='utf-8')
            (packet / 'frames.txt').write_text(
                lines['init_frames'][0] + LF, encoding='utf-8')
            mismatches = []
            checker.check_excerpts(packet, lines, good, mismatches)
            self.assertEqual(mismatches, [])
            # bool excerpt count must not alias 1
            aliased = {'excerpts': {'init-array.txt': True, 'frames.txt': 1}}
            mismatches = []
            checker.check_excerpts(packet, lines, aliased, mismatches)
            self.assertEqual(len(mismatches), 1)
            # stray whitespace / blank lines / missing final LF reject
            for text in (lines['init_lines'][0] + ' ' + LF,
                         LF + lines['init_lines'][0] + LF,
                         lines['init_lines'][0]):
                (packet / 'init-array.txt').write_text(
                    text, encoding='utf-8')
                self.rejects(lambda: checker.check_excerpts(
                    packet, lines, good, []))
            # duplicate JSON keys and NaN must not fold into the packet
            evidence = packet / 'evidence.json'
            for text in ('{"a": 1, "a": 1}', '{"a": NaN}',
                         '{"a": Infinity}', '[1]'):
                evidence.write_text(text, encoding='utf-8')
                self.rejects(lambda: checker.load_evidence(evidence))
            evidence.write_text('{"a": 1}', encoding='utf-8')
            self.assertEqual(checker.load_evidence(evidence), {'a': 1})


if __name__ == '__main__':
    unittest.main()
