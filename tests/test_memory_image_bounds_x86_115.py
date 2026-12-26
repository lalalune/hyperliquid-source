import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402

SECTION_VA = 0x1000
SECTION_SIZE = 16


def memory():
    """A Memory over one 16-byte file-backed section at 0x1000.

    The blob continues past the section with 0xEE bytes, standing in
    for whatever file content follows the section; those bytes are
    not mapped at SECTION_VA + SECTION_SIZE or beyond.
    """
    image = object.__new__(x86_115.Image)
    image.blob = bytes(range(SECTION_SIZE)) + b"\xee" * 16
    section = {"name": ".rodata", "type": 1, "address": SECTION_VA,
               "offset": 0, "size": SECTION_SIZE}
    image.sections = [section]
    image.mapped = [section]
    image.named = {".rodata": section}
    return x86_115.Memory(image)


class MemoryImageBoundsTests(unittest.TestCase):
    """bytes_at checked only that the start address lay inside a
    file-backed section, then sliced the blob, so a load straddling
    the section end silently returned the following file bytes as if
    they were mapped at the next virtual addresses. A narrow read of
    a wide statics slot raised OverflowError instead of returning
    the low bytes. Both must fail closed / truncate like a load."""

    def test_read_inside_section(self):
        mem = memory()
        self.assertEqual(mem.read(SECTION_VA + 8, 8), 0x0F0E0D0C0B0A0908)
        self.assertEqual(mem.read(SECTION_VA + 15, 1), 15)

    def test_read_straddling_section_end_refuses(self):
        mem = memory()
        with self.assertRaises(x86_115.Halt):
            mem.read(SECTION_VA + 12, 8)
        with self.assertRaises(x86_115.Halt):
            mem.bytes_at(SECTION_VA + 15, 2)

    def test_read_outside_section_refuses(self):
        with self.assertRaises(x86_115.Halt):
            memory().read(SECTION_VA + SECTION_SIZE, 1)

    def test_statics_narrow_read_truncates(self):
        mem = memory()
        mem.statics[0x2000] = 0x1122334455667788
        self.assertEqual(mem.read(0x2000, 8), 0x1122334455667788)
        self.assertEqual(mem.read(0x2000, 4), 0x55667788)
        self.assertEqual(mem.read(0x2000, 1), 0x88)


if __name__ == "__main__":
    unittest.main()
