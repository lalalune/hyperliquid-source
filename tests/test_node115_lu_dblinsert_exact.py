"""Exact-shape controls for check() in tools/node115_lu_dblinsert.py.

The verifier runs main() only under __main__, so the test imports it,
records the verdicts sent to fail() and passes check() a small ELF image
whose .text starts with the bytes it compares.
"""
import importlib.util
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEXT = 0x2000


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


def load_check():
    spec = importlib.util.spec_from_file_location(
        'node115_lu_dblinsert', ROOT / 'tools' / 'node115_lu_dblinsert.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    fails = []

    def fail(msg):
        fails.append(msg)
        raise SystemExit(msg)

    module.fail = fail
    image = elf_image(b'\xf3\x0f\x1e\xfa' + b'\x00' * 16)

    def check(va, want, label):
        module.check(va, want, label, image)

    return check, fails


class CheckExactTests(unittest.TestCase):
    def test_check_exact_va_want_label(self):
        check, fails = load_check()
        # Empty want passed vacuously at any va before the fix.
        with self.assertRaisesRegex(TypeError, 'non-empty exact bytes'):
            check(0x9999, b'', 'empty')
        for bad_want in ('f30f', bytearray(b'\xf3'), None):
            with self.subTest(want=bad_want):
                with self.assertRaisesRegex(TypeError, 'non-empty exact bytes'):
                    check(TEXT, bad_want, 'entry')
        for bad_va in (True, '0x2000', float(TEXT), None):
            with self.subTest(va=bad_va):
                with self.assertRaisesRegex(TypeError, 'exact int va'):
                    check(bad_va, b'\xf3', 'entry')
        with self.assertRaisesRegex(TypeError, 'exact str label'):
            check(TEXT, b'\xf3\x0f\x1e\xfa', 123)
        with self.assertRaisesRegex(ValueError, r'outside \.text'):
            check(TEXT + 0x9999, b'\xf3', 'past the image')
        self.assertEqual(fails, [])
        check(TEXT, b'\xf3\x0f\x1e\xfa', 'entry')
        with self.assertRaises(SystemExit):
            check(TEXT, b'\x00', 'mismatch')
        self.assertEqual(fails, ['mismatch at 0x2000: f3 != 00'])


if __name__ == '__main__':
    unittest.main()
