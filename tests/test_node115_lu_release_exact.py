"""Exact-shape controls for read() in tools/node115_lu_release.py.

read() opens BIN through the validated identity reader and accepts only
ranges inside .text, so the whole module is loaded (its verifier runs only
under __main__) and BIN names a synthetic image.
"""
import importlib.util
import struct
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEXT_VA = 0x2000


def load_tool():
    spec = importlib.util.spec_from_file_location(
        'node115_lu_release', ROOT / 'tools' / 'node115_lu_release.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def synthetic_elf(text):
    """ELF header, .text at file offset TEXT_VA - 0x1000, then the tables."""
    names = b'\0.text\0.eh_frame\0.rela.dyn\0.shstrtab\0'
    names += bytes(-len(names) % 8)
    names_offset = TEXT_VA - 0x1000 + len(text)
    table = bytes(64)
    for name, kind, addr, offset, size in (
            (b'.text', 1, TEXT_VA, TEXT_VA - 0x1000, len(text)),
            (b'.eh_frame', 1, 0, 0, 0),
            (b'.rela.dyn', 4, 0, 0, 0),
            (b'.shstrtab', 3, 0, names_offset, len(names))):
        table += struct.pack('<IIQQQQIIQQ', names.index(name + b'\0'),
                             kind, 0, addr, offset, size, 0, 0, 1, 0)
    header = struct.pack('<16sHHIQQQIHHHHHH', b'\x7fELF\x02\x01\x01', 2, 62,
                         1, 0, 0, names_offset + len(names), 0, 64, 0, 0,
                         64, 5, 4)
    return header.ljust(TEXT_VA - 0x1000, b'\0') + text + names + table


class ReadExactTests(unittest.TestCase):
    def test_read_exact_va_n_bounds(self):
        text = bytes(range(256)) * 32
        end = TEXT_VA + len(text)
        module = load_tool()
        with tempfile.TemporaryDirectory() as directory:
            module.BIN = Path(directory).resolve() / 'image'
            module.BIN.write_bytes(synthetic_elf(text))
            read = module.read
            # va below 0x1000 sliced the tail and n<=0 returned bytes
            # before the fix; bool va/n aliased 1.
            for va, n in [(TEXT_VA, 0), (TEXT_VA, -1), (True, 1),
                          (TEXT_VA, True)]:
                with self.subTest(va=va, n=n):
                    with self.assertRaisesRegex(TypeError, 'exact int va'):
                        read(va, n)
            for va, n in [(0xFFF, 2), (TEXT_VA - 1, 2), (end - 1, 2),
                          (end, 1)]:
                with self.subTest(va=va, n=n):
                    with self.assertRaisesRegex(ValueError, r'outside \.text'):
                        read(va, n)
            with self.assertRaisesRegex(ValueError, r'exact int in \[1, '):
                read(0, 2)
            self.assertEqual(read(TEXT_VA, 2), b'\x00\x01')
            self.assertEqual(read(end - 2, 2), b'\xfe\xff')


if __name__ == '__main__':
    unittest.main()
