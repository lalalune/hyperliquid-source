"""Fail-closed controls for book_insert_ring_115 section lookups.

Image.named is a dict built last-wins, so a duplicated .text/.rela.dyn
silently decided which bytes text_bytes()/relocations() read; the
section type was never checked, so an SHT_NOBITS .text returned
unrelated file bytes at its offset and a non-SHT_RELA .rela.dyn was
parsed as relocations; a missing section raised KeyError instead of
EvidenceError; and the harness RELATIVE maps collapsed duplicate
r_offset records last-wins (including a RELATIVE slot also written
by a GLOB_DAT record), so a second record silently repointed a slot
the book-insert proof relies on."""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import book_insert_ring_115 as subject


def elf(sections):
    """Minimal ELF64-LE image: [(name, type, payload)] plus .eh_frame/.shstrtab."""
    sections = list(sections) + [('.eh_frame', 1, b'\0' * 4)]
    names = b'\0'
    offsets = {}
    for name, _typ, _payload in sections:
        if name not in offsets:
            offsets[name] = len(names)
            names += name.encode() + b'\0'
    shstr_name = len(names)
    names += b'.shstrtab\0'
    body = bytearray(b'\x7fELF\x02\x01' + b'\0' * 58)
    rows = [(0, 0, 0, 0, 0)]
    for name, typ, payload in sections:
        off = len(body)
        body += payload
        rows.append((offsets[name], typ, 0x1000 + off, off, len(payload)))
    shstr_off = len(body)
    body += names
    rows.append((shstr_name, 3, 0, shstr_off, len(names)))
    shoff = len(body)
    for name_off, typ, addr, off, size in rows:
        body += struct.pack('<IIQQQQIIQQ', name_off, typ, 0, addr, off,
                            size, 0, 0, 1, 0)
    struct.pack_into('<Q', body, 40, shoff)
    struct.pack_into('<HHH', body, 58, 64, len(rows), len(rows) - 1)
    return bytes(body)


def rela(*entries):
    return b''.join(struct.pack('<QQq', off, info, addend)
                    for off, info, addend in entries)


class BookInsertRingRelaExactTest(unittest.TestCase):
    def image(self, sections):
        return subject.Image(elf(sections))

    def relative(self, image):
        return image.relative()

    def test_valid_sections_are_read(self):
        image = self.image([('.text', 1, b'\x90\xc3'),
                            ('.rela.dyn', 4, rela((0x2000, 8, 0x3000)))])
        self.assertEqual(image.text_bytes()[1], b'\x90\xc3')
        self.assertEqual(list(image.relocations()), [(0x2000, 8, 0x3000, 0)])
        self.assertEqual(self.relative(image), {0x2000: 0x3000})

    def test_duplicate_text_is_refused(self):
        image = self.image([('.text', 1, b'\x90'), ('.text', 1, b'\xc3')])
        with self.assertRaises(subject.EvidenceError):
            image.text_bytes()

    def test_duplicate_rela_is_refused(self):
        image = self.image([('.rela.dyn', 4, rela((0x2000, 8, 1))),
                            ('.rela.dyn', 4, rela((0x2000, 8, 2)))])
        with self.assertRaises(subject.EvidenceError):
            list(image.relocations())

    def test_nobits_text_is_refused(self):
        image = self.image([('.text', 8, b'\x90\xc3')])
        with self.assertRaises(subject.EvidenceError):
            image.text_bytes()

    def test_non_rela_rela_dyn_is_refused(self):
        image = self.image([('.rela.dyn', 1, rela((0x2000, 8, 1)))])
        with self.assertRaises(subject.EvidenceError):
            list(image.relocations())

    def test_missing_text_is_evidence_error(self):
        image = self.image([('.rela.dyn', 4, rela((0x2000, 8, 1)))])
        with self.assertRaises(subject.EvidenceError):
            image.text_bytes()

    def test_missing_rela_is_evidence_error(self):
        image = self.image([('.text', 1, b'\x90')])
        with self.assertRaises(subject.EvidenceError):
            list(image.relocations())

    def test_truncated_rela_is_refused(self):
        image = self.image([('.rela.dyn', 4, rela((0x2000, 8, 1)) + b'\0' * 8)])
        with self.assertRaises(subject.EvidenceError):
            list(image.relocations())

    def test_duplicate_relative_slot_is_refused(self):
        image = self.image([('.rela.dyn', 4, rela((0x2000, 8, 1),
                                                  (0x2000, 8, 2)))])
        with self.assertRaises(subject.EvidenceError):
            self.relative(image)

    def test_relative_then_glob_dat_slot_is_refused(self):
        image = self.image([('.rela.dyn', 4, rela((0x2000, 8, 0x3000),
                                                  (0x2000, 6, 0)))])
        with self.assertRaises(subject.EvidenceError):
            self.relative(image)

    def test_glob_dat_then_relative_slot_is_refused(self):
        image = self.image([('.rela.dyn', 4, rela((0x2000, 6, 0),
                                                  (0x2000, 8, 0x3000)))])
        with self.assertRaises(subject.EvidenceError):
            self.relative(image)

    def test_relative_and_glob_dat_distinct_slots_are_read(self):
        image = self.image([('.rela.dyn', 4, rela((0x2000, 8, 0x3000),
                                                  (0x2008, 6, 0)))])
        self.assertEqual(self.relative(image), {0x2000: 0x3000})

    def test_out_of_bounds_text_is_refused(self):
        image = self.image([('.text', 1, b'\x90\xc3')])
        for row in image.sections:
            if row['name'] == '.text':
                row['size'] += 4096
        with self.assertRaises(subject.EvidenceError):
            image.text_bytes()

    def test_out_of_bounds_rela_is_refused(self):
        image = self.image([('.rela.dyn', 4, rela((0x2000, 8, 1)))])
        for row in image.sections:
            if row['name'] == '.rela.dyn':
                row['size'] += 24 * 64
        with self.assertRaises(subject.EvidenceError):
            list(image.relocations())

    def test_duplicate_glob_dat_symbol_slot_is_refused(self):
        image = self.image([('.rela.dyn', 4, rela((0x2000, (1 << 32) | 6, 0),
                                                  (0x2000, (2 << 32) | 6, 0)))])
        with self.assertRaises(subject.EvidenceError):
            image.symbols()

    def test_distinct_symbol_slots_are_read(self):
        image = self.image([('.rela.dyn', 4, rela((0x2000, (1 << 32) | 6, 0),
                                                  (0x2008, (2 << 32) | 6, 0)))])
        self.assertEqual(image.symbols(), {0x2000: (1, 6), 0x2008: (2, 6)})


if __name__ == '__main__':
    unittest.main()
