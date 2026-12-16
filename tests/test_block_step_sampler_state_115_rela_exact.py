"""Fail-closed controls for block_step_sampler_state_115 section lookups.

text() picked .text with next() first-wins (duplicate silently shadowed,
missing raised StopIteration, SHT_NOBITS accepted as code bytes), and
relative_relocations() collapsed duplicate RELATIVE slots last-wins,
accepted a RELATIVE record carrying a symbol index, and merged a
duplicated relocation section into the map bind() trusts.
"""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import block_step_sampler_state_115 as subject


def elf(sections):
    """Minimal ELF64-LE image: [(name, type, payload)] plus .shstrtab."""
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


TEXT = ('.text', 1, b'\x90\xc3')
RELA = ('.rela.dyn', 4, rela((0x2000, 8, 0x3000)))


class BlockStepSamplerState115RelaExactTest(unittest.TestCase):
    def test_valid_sections_are_read(self):
        data = elf([TEXT, RELA])
        self.assertEqual(subject.relative_relocations(data), {0x2000: 0x3000})
        addr, code = subject.text(data)
        self.assertEqual(code, b'\x90\xc3')

    def test_distinct_rela_sections_are_read(self):
        data = elf([TEXT, RELA, ('.rela.plt', 4, rela((0x2008, 7, 0)))])
        self.assertEqual(subject.relative_relocations(data), {0x2000: 0x3000})

    def test_duplicate_text_is_refused(self):
        with self.assertRaises(ValueError):
            subject.text(elf([TEXT, ('.text', 1, b'\xc3'), RELA]))

    def test_nobits_text_is_refused(self):
        with self.assertRaises(ValueError):
            subject.text(elf([('.text', 8, b'\x90\xc3'), RELA]))

    def test_missing_text_is_value_error(self):
        with self.assertRaises(ValueError):
            subject.text(elf([RELA]))

    def test_duplicate_rela_section_is_refused(self):
        with self.assertRaises(ValueError):
            subject.relative_relocations(elf(
                [TEXT, RELA, ('.rela.dyn', 4, rela((0x2008, 8, 2)))]))

    def test_duplicate_relative_slot_is_refused(self):
        with self.assertRaises(ValueError):
            subject.relative_relocations(elf([TEXT, ('.rela.dyn', 4, rela(
                (0x2000, 8, 1), (0x2000, 8, 2)))]))

    def test_relative_then_glob_dat_slot_is_refused(self):
        with self.assertRaises(ValueError):
            subject.relative_relocations(elf([TEXT, ('.rela.dyn', 4, rela(
                (0x2000, 8, 0x3000), (0x2000, 6, 0)))]))

    def test_glob_dat_then_relative_slot_is_refused(self):
        with self.assertRaises(ValueError):
            subject.relative_relocations(elf([TEXT, ('.rela.dyn', 4, rela(
                (0x2000, 6, 0), (0x2000, 8, 0x3000)))]))

    def test_relative_with_symbol_index_is_refused(self):
        with self.assertRaises(ValueError):
            subject.relative_relocations(elf([TEXT, ('.rela.dyn', 4, rela(
                (0x2000, (7 << 32) | 8, 0x3000)))]))

    def test_truncated_rela_is_refused(self):
        with self.assertRaises(ValueError):
            subject.relative_relocations(elf([TEXT, ('.rela.dyn', 4,
                rela((0x2000, 8, 1)) + b'\0' * 8)]))


if __name__ == '__main__':
    unittest.main()
