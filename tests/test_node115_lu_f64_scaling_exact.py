"""Exact-shape controls for _va_to_offset() in tools/node115_lu_f64_scaling.py.

The verifier runs its checks only under __main__, so the test imports it
and calls _va_to_offset() together with the module validators it uses.
"""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SECS = [{'type': 1, 'address': 0x1000, 'size': 0x100, 'offset': 0x200}]
# Long enough to back the section: mapped offsets must be inside the image.
IMAGE = bytes(0x300)


def load_va_to_offset():
    spec = importlib.util.spec_from_file_location(
        'node115_lu_f64_scaling',
        ROOT / 'tools' / 'node115_lu_f64_scaling.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module._va_to_offset


class VaToOffsetExactTests(unittest.TestCase):
    def test_va_to_offset_exact_int_va(self):
        va_to_offset = load_va_to_offset()
        # Float va inside a section returned a float offset before
        # the fix; float va outside masked the mapping error with a
        # format-spec ValueError from the {va:#x} error path.
        for va in [True, float(0x1010), float(0x9999), '0x1010', None]:
            with self.subTest(va=va):
                with self.assertRaisesRegex(TypeError, 'exact int va'):
                    va_to_offset(IMAGE, SECS, va)
        with self.assertRaisesRegex(ValueError, 'No file mapping'):
            va_to_offset(IMAGE, SECS, 0x9999)
        self.assertEqual(va_to_offset(IMAGE, SECS, 0x1000), 0x200)
        self.assertEqual(va_to_offset(IMAGE, SECS, 0x1010), 0x210)


if __name__ == '__main__':
    unittest.main()
