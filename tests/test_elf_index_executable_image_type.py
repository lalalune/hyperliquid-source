"""Only alloc PROGBITS sections are the executable image elf_index reads."""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from elf_index import entry_file_offset, unwind_index

NAMES = b'\0.text\0.eh_frame\0.eh_frame_hdr\0.shstrtab\0'
# Name offsets: .text=1, .eh_frame=7, .eh_frame_hdr=17, .shstrtab=31.
HDR_VA = 0x402000
HDR_OFF = 0x3000
FRAME_VA = 0x401000
ENTRY = 0x400100


def build(text_type=1):
    data = bytearray(0x4000)
    data[0:16] = b'\x7fELF\x02\x01\x01' + b'\0' * 9
    struct.pack_into('<HHIQQQIHHHHHH', data, 16,
                     2, 0x3E, 1, ENTRY, 0, 64, 0, 64, 0, 0, 64, 5, 4)

    def section(index, name, typ, flags, addr, off, size):
        struct.pack_into('<IIQQQQIIQQ', data, 64 + index * 64,
                         name, typ, flags, addr, off, size, 0, 0, 1, 0)

    section(1, 1, text_type, 0x6, 0x400000, 0x1000, 0x800)   # .text
    section(2, 7, 1, 0x2, FRAME_VA, 0x2000, 0x100)           # .eh_frame
    section(3, 17, 1, 0x2, HDR_VA, HDR_OFF, 20)              # .eh_frame_hdr
    section(4, 31, 3, 0, 0, 64 + 5 * 64, len(NAMES))         # .shstrtab
    data[64 + 5 * 64:64 + 5 * 64 + len(NAMES)] = NAMES
    data[HDR_OFF:HDR_OFF + 4] = bytes([1, 0x1b, 0x03, 0x3b])
    struct.pack_into('<i', data, HDR_OFF + 4, FRAME_VA - (HDR_VA + 4))
    struct.pack_into('<I', data, HDR_OFF + 8, 1)
    struct.pack_into('<ii', data, HDR_OFF + 12,
                     ENTRY - HDR_VA, 0x401010 - HDR_VA)
    return bytes(data)


class ExecutableImageTypeTests(unittest.TestCase):
    def test_note_section_is_not_the_executable_image(self):
        # A NOTE section carrying alloc+exec flags holds no code an
        # entry point or unwind start can name; the identity reader
        # already refuses NOTE for .eh_frame/.eh_frame_hdr, but the
        # entry and unwind-start lookups accepted any non-NOBITS type.
        image = build(text_type=7)
        with self.assertRaisesRegex(ValueError, 'entry'):
            entry_file_offset(image)
        with self.assertRaisesRegex(ValueError, 'outside executable'):
            unwind_index(image)

    def test_progbits_text_still_resolves(self):
        image = build(text_type=1)
        self.assertEqual(entry_file_offset(image), 0x1100)
        _, entries = unwind_index(image)
        self.assertEqual([(e['start'], e['section']) for e in entries],
                         [(ENTRY, '.text')])


if __name__ == '__main__':
    unittest.main()
