"""Regression tests: Image.read must not cross the containing section.

read() only checked that the start VA lay in a mapped section, so a
read starting near a section's end silently returned bytes from
whatever file region followed it, and word() unpacked a qword
spanning two sections.  code() in the same class already requires
the whole range inside .text.
"""
import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import evm_block_header_vec_115 as t  # noqa: E402


def build_elf(sections):
    """sections: list of (name, type, flags, addr, content bytes)."""
    names = b'\0'
    name_off = {}
    for name, *_ in sections:
        name_off[name] = len(names)
        names += name.encode() + b'\0'
    shstr_off = len(names)
    names += b'.shstrtab\0'
    body = bytearray(64)
    rows = [(0, 0, 0, 0, 0, 0)]
    for name, typ, flags, addr, content in sections:
        off = len(body)
        body += content
        rows.append((name_off[name], typ, flags, addr, off, len(content)))
    off = len(body)
    body += names
    rows.append((shstr_off, 3, 0, 0, off, len(names)))
    shoff = len(body)
    for name, typ, flags, addr, off, size in rows:
        body += struct.pack('<IIQQQQIIQQ', name, typ, flags, addr, off, size,
                            0, 0, 1, 0)
    body[:64] = struct.pack('<16sHHIQQQIHHHHHH',
                            b'\x7fELF\x02\x01\x01' + b'\0' * 9,
                            2, 0x3e, 1, 0, 0, shoff, 0, 64, 0, 0, 64,
                            len(rows), len(rows) - 1)
    return bytes(body)


def make_image():
    # .text is 8 bytes at 0x1000; the name table follows it in the file.
    data = build_elf([
        ('.text', 1, 0x6, 0x1000, b'\x01\x02\x03\x04\x05\x06\x07\x08'),
        ('.rela.dyn', 4, 0x2, 0x2000, b''),
    ])
    return t.Image(data, check=False)


class ReadBoundsTests(unittest.TestCase):
    def test_in_section_read_still_works(self):
        image = make_image()
        self.assertEqual(image.read(0x1000, 8),
                         b'\x01\x02\x03\x04\x05\x06\x07\x08')
        self.assertEqual(image.word(0x1000), 0x0807060504030201)

    def test_read_crossing_section_end_refused(self):
        image = make_image()
        with self.assertRaises(t.ToolError):
            image.read(0x1006, 8)

    def test_word_crossing_section_end_refused(self):
        image = make_image()
        with self.assertRaises(t.ToolError):
            image.word(0x1004)

    def test_non_positive_size_refused(self):
        image = make_image()
        with self.assertRaises(t.ToolError):
            image.read(0x1000, 0)
        with self.assertRaises(t.ToolError):
            image.read(0x1000, -4)


if __name__ == '__main__':
    unittest.main()
