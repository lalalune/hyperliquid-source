"""Fail-closed controls for evm_l1_to_evm_transfer_115 section lookups.

Image.__init__ picked .rela.dyn/.text with next() first-wins, so a
duplicated section silently decided which relocation table/code bytes
the proof reads; section types were never checked, so an SHT_NOBITS
.text or a non-SHT_RELA .rela.dyn was accepted; a missing section
raised StopIteration instead of ToolError; a truncated RELA tail was silently dropped; and the
relative/imports maps collapsed duplicate r_offset records last-wins
(including RELATIVE+GLOB_DAT cross-kind), silently repointing a slot.
"""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import evm_l1_to_evm_transfer_115 as subject


def elf(sections, inflate=None):
    """Minimal ELF64-LE image: [(name, type, payload)] plus .shstrtab.

    inflate=(name, extra) grows that section header's size past its
    payload, to model a section extending past the end of the file.
    """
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
        size = len(payload) + (inflate[1] if inflate and inflate[0] == name else 0)
        rows.append((offsets[name], typ, 0x1000 + off, off, size))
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


class EvmL1ToEvmTransfer115RelaExactTest(unittest.TestCase):
    def image(self, sections, inflate=None):
        return subject.Image(elf(sections, inflate), check=False)

    def test_valid_sections_are_read(self):
        image = self.image([TEXT, RELA])
        self.assertEqual(image.relative, {0x2000: 0x3000})
        self.assertEqual(image.imports, {})
        self.assertEqual(image.text['size'], 2)

    def test_relative_and_glob_dat_distinct_slots_are_read(self):
        image = self.image([TEXT, ('.rela.dyn', 4, rela(
            (0x2000, 8, 0x3000), (0x2008, (5 << 32) | 6, 0)))])
        self.assertEqual(image.relative[0x2000], 0x3000)
        self.assertEqual(image.imports, {0x2008: 5})

    def test_duplicate_text_is_refused(self):
        with self.assertRaises(subject.ToolError):
            self.image([TEXT, ('.text', 1, b'\xc3'), RELA])

    def test_duplicate_rela_is_refused(self):
        with self.assertRaises(subject.ToolError):
            self.image([TEXT, RELA,
                        ('.rela.dyn', 4, rela((0x2000, 8, 2)))])

    def test_nobits_text_is_refused(self):
        with self.assertRaises(subject.ToolError):
            self.image([('.text', 8, b'\x90\xc3'), RELA])

    def test_non_rela_rela_dyn_is_refused(self):
        with self.assertRaises(subject.ToolError):
            self.image([TEXT, ('.rela.dyn', 1, rela((0x2000, 8, 1)))])

    def test_missing_text_is_tool_error(self):
        with self.assertRaises(subject.ToolError):
            self.image([RELA])

    def test_missing_rela_is_tool_error(self):
        with self.assertRaises(subject.ToolError):
            self.image([TEXT])

    def test_truncated_rela_is_refused(self):
        with self.assertRaises(subject.ToolError):
            self.image([TEXT, ('.rela.dyn', 4,
                               rela((0x2000, 8, 1)) + b'\0' * 8)])

    def test_duplicate_relative_slot_is_refused(self):
        with self.assertRaises(subject.ToolError):
            self.image([TEXT, ('.rela.dyn', 4, rela(
                (0x2000, 8, 1), (0x2000, 8, 2)))])

    def test_relative_then_glob_dat_slot_is_refused(self):
        with self.assertRaises(subject.ToolError):
            self.image([TEXT, ('.rela.dyn', 4, rela(
                (0x2000, 8, 0x3000), (0x2000, 6, 0)))])

    def test_glob_dat_then_relative_slot_is_refused(self):
        with self.assertRaises(subject.ToolError):
            self.image([TEXT, ('.rela.dyn', 4, rela(
                (0x2000, 6, 0), (0x2000, 8, 0x3000)))])

    def test_duplicate_glob_dat_slot_is_refused(self):
        with self.assertRaises(subject.ToolError):
            self.image([TEXT, ('.rela.dyn', 4, rela(
                (0x2000, (3 << 32) | 6, 0), (0x2000, (5 << 32) | 6, 0)))])

    def test_out_of_bounds_rela_is_refused(self):
        with self.assertRaises(subject.ToolError):
            self.image([TEXT, RELA], inflate=('.rela.dyn', 24 * 64))

    def test_out_of_bounds_text_is_refused(self):
        with self.assertRaises(subject.ToolError):
            self.image([TEXT, RELA], inflate=('.text', 4096))

    def test_relative_with_symbol_index_is_refused(self):
        with self.assertRaises(subject.ToolError):
            self.image([TEXT, ('.rela.dyn', 4, rela(
                (0x2000, (7 << 32) | 8, 0x3000)))])


if __name__ == '__main__':
    unittest.main()
