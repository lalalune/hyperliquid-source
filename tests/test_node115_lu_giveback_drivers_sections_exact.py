"""Exact-bytes controls for elf_sections() in tools/node115_lu_giveback_drivers.py.

The verifier runs its checks only under __main__, so the test imports it.
"""
import importlib.util
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_elf_sections():
    spec = importlib.util.spec_from_file_location(
        'node115_lu_giveback_drivers',
        ROOT / 'tools' / 'node115_lu_giveback_drivers.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.elf_sections


def synthetic_elf():
    shstr = b"\0.shstrtab\0"
    hdr = bytearray(64)
    hdr[:6] = b"\x7fELF\x02\x01"
    hdr[6] = 1
    struct.pack_into("<Q", hdr, 0x28, 64 + len(shstr))
    struct.pack_into("<HHH", hdr, 0x3a, 64, 2, 1)
    return (bytes(hdr) + shstr + bytes(64)
            + struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, 64,
                          len(shstr), 0, 0, 1, 0))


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
        self.assertEqual(sorted(sections.keys()), ['', '.shstrtab'])


if __name__ == '__main__':
    unittest.main()
