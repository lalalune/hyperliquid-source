"""Exact-bytes controls for elf_sections() in tools/node115_lu_classsearch.py.

elf_sections() reads through the validated identity reader, so the whole
module is loaded and the synthetic image carries the sections it requires.
"""
import importlib.util
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_elf_sections():
    spec = importlib.util.spec_from_file_location(
        'node115_lu_classsearch', ROOT / 'tools' / 'node115_lu_classsearch.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.elf_sections


def synthetic_elf(names=(b".text", b".eh_frame", b".rela.dyn")):
    shstr = b"\0" + b"\0".join(names + (b".shstrtab",)) + b"\0"
    shstr += bytes(-len(shstr) % 8)
    count = len(names) + 2
    hdr = bytearray(64)
    hdr[:6] = b"\x7fELF\x02\x01"
    hdr[6] = 1
    struct.pack_into("<HI", hdr, 18, 62, 1)
    struct.pack_into("<Q", hdr, 0x28, 64 + len(shstr))
    struct.pack_into("<HHH", hdr, 0x3a, 64, count, count - 1)
    table = bytes(64)
    for name in names:
        # One byte of the image each, at VA = file offset + 0x1000.
        table += struct.pack("<IIQQQQIIQQ", shstr.index(name + b"\0"),
                             1, 0, 0x1000, 0, 1, 0, 0, 1, 0)
    table += struct.pack("<IIQQQQIIQQ", shstr.index(b".shstrtab\0"),
                         3, 0, 0, 64, len(shstr), 0, 0, 1, 0)
    return bytes(hdr) + shstr + table


class ExactBytesTests(unittest.TestCase):
    def test_elf_sections_requires_exact_bytes(self):
        elf_sections = load_elf_sections()
        data = synthetic_elf()

        class SubBytes(bytes):
            pass

        for image in (bytearray(data), SubBytes(data), memoryview(data)):
            with self.subTest(image=type(image).__name__):
                with self.assertRaisesRegex(ValueError, 'exact bytes'):
                    elf_sections(image)
        result = elf_sections(data)
        sections = result[0] if isinstance(result, tuple) else result
        self.assertEqual(sorted(sections.keys()),
                         ['', '.eh_frame', '.rela.dyn', '.shstrtab', '.text'])
        # A bare image is refused for its missing sections.
        with self.assertRaisesRegex(ValueError, 'no .text section'):
            elf_sections(synthetic_elf(names=()))


if __name__ == '__main__':
    unittest.main()
