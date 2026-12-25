"""Exact-shape controls for check() in tools/node115_lu_slotinsert.py.

check() reads its bytes through the validated identity reader, so the whole
module is loaded (its verifier runs only under __main__), the image is a
synthetic ELF whose .text holds the bytes, and fail() records its message.
"""
import importlib.util
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEXT_VA = 0x2000


def load_check():
    spec = importlib.util.spec_from_file_location(
        'node115_lu_slotinsert', ROOT / 'tools' / 'node115_lu_slotinsert.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    fails = []

    def fail(msg):
        fails.append(msg)
        raise SystemExit(msg)

    module.fail = fail
    return module.check, fails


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


class CheckExactTests(unittest.TestCase):
    def test_check_exact_va_want_label(self):
        check, fails = load_check()
        data = synthetic_elf(b'\xf3\x0f\x1e\xfa' + b'\x00' * 12)
        # Empty want passed vacuously at any va before the fix.
        with self.assertRaisesRegex(TypeError, 'non-empty exact bytes'):
            check(0x9999, b'', 'empty', data)
        for bad_want in ('f30f', bytearray(b'\xf3'), None):
            with self.subTest(want=bad_want):
                with self.assertRaisesRegex(TypeError, 'non-empty exact bytes'):
                    check(TEXT_VA, bad_want, 'entry', data)
        for bad_va in (True, '0x2000', 8192.0, None):
            with self.subTest(va=bad_va):
                with self.assertRaisesRegex(TypeError, 'exact int va'):
                    check(bad_va, b'\xf3', 'entry', data)
        with self.assertRaisesRegex(TypeError, 'exact str label'):
            check(TEXT_VA, b'\xf3\x0f\x1e\xfa', 123, data)
        self.assertEqual(fails, [])
        check(TEXT_VA, b'\xf3\x0f\x1e\xfa', 'entry', data)
        self.assertEqual(fails, [])
        with self.assertRaises(SystemExit):
            check(TEXT_VA, b'\x00', 'mismatch', data)
        self.assertEqual(fails, ['mismatch at 0x2000: f3 != 00'])


if __name__ == '__main__':
    unittest.main()
