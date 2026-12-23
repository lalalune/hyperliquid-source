"""Exact-shape controls for read() in tools/node115_lu_chain.py.

The verifier runs its checks only under __main__, so the test imports it.
read() takes its bytes from the pinned binary path; the test points that
path at a small ELF image whose .text holds a known byte pattern.
"""
import importlib.util
import struct
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEXT = 0x2000
BODY = bytes(range(256)) * 2


def load_tool():
    spec = importlib.util.spec_from_file_location(
        'node115_lu_chain', ROOT / 'tools' / 'node115_lu_chain.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def elf_image(body):
    """ELF64 x86-64 image holding body in .text at TEXT (offset TEXT - 0x1000)."""
    names = b'\x00.text\x00.eh_frame\x00.rela.dyn\x00.shstrtab\x00'
    text = TEXT - 0x1000
    image = bytearray(text) + body + names
    image += bytes(-len(image) % 8)
    image[:64] = struct.pack(
        '<16sHHIQQQIHHHHHH', b'\x7fELF\x02\x01\x01' + bytes(9), 2, 62, 1,
        0, 0, len(image), 0, 64, 0, 0, 64, 5, 4)
    for name, kind, addr, offset, size in (
            (0, 0, 0, 0, 0), (1, 1, TEXT, text, len(body)),
            (7, 1, 0, text, 0), (17, 4, 0, text, 0),
            (27, 3, 0, text + len(body), len(names))):
        image += struct.pack('<IIQQQQIIQQ', name, kind, 0, addr, offset,
                             size, 0, 0, 1, 0)
    return bytes(image)


class ChainReadExactTests(unittest.TestCase):
    def test_read_exact_va_n_bounds(self):
        tool = load_tool()
        read = tool.read
        with tempfile.TemporaryDirectory() as temp:
            tool.BIN = Path(temp).resolve() / 'image'
            tool.BIN.write_bytes(elf_image(BODY))
            for va, n in [(True, 1), (float(TEXT), 1), ('0x2000', 1),
                          (None, 1), (TEXT, True), (TEXT, 0), (TEXT, -1)]:
                with self.subTest(va=va, n=n):
                    with self.assertRaisesRegex(TypeError, 'exact int va'):
                        read(va, n)
            with self.assertRaisesRegex(ValueError, 'virtual address must be'):
                read(0, 2)
            for va, n in [(0x800, 2), (0x1000, 2), (TEXT - 1, 2),
                          (TEXT + len(BODY) - 1, 2)]:
                with self.subTest(va=va, n=n):
                    with self.assertRaisesRegex(ValueError, r'outside \.text'):
                        read(va, n)
            self.assertEqual(read(TEXT, 2), b'\x00\x01')
            self.assertEqual(read(TEXT + len(BODY) - 2, 2), BODY[-2:])


if __name__ == '__main__':
    unittest.main()
