"""Exact-shape controls for read() in tools/node115_lu_chain.py.

read() used to slice a module DATA image; it now reads the pinned node #115
binary through the validated reader and accepts only ranges inside .text,
so the test imports the module and compares with an independent ELF read.
"""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_tool():
    """Import the verifier (main() runs only under __main__) so its
    read helpers are the ones the function under test calls."""
    spec = importlib.util.spec_from_file_location(
        'node115_lu_chain_under_test', ROOT / 'tools' / 'node115_lu_chain.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def text_section():
    import sys
    sys.path.insert(0, str(ROOT / 'tools'))
    from elf_index import sections
    image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    text, = [s for s in sections(image) if s['name'] == '.text']
    return image, text


class ChainReadExactTests(unittest.TestCase):
    def test_read_exact_va_n_bounds(self):
        read = load_tool().read
        image, text = text_section()
        lo, hi = text['address'], text['address'] + text['size']
        for va, n in [(True, 1), (4096.0, 1), ('0x1000', 1), (None, 1),
                      (0x1000, True), (0x1000, 0), (0x1000, -1)]:
            with self.subTest(va=va, n=n):
                with self.assertRaisesRegex(TypeError, 'exact int va'):
                    read(va, n)
        # Below .text used to slice from the file tail; past its end
        # used to return short or neighbouring bytes.
        with self.assertRaisesRegex(ValueError, 'virtual address must be an exact int'):
            read(0, 2)
        for va, n in [(0x800, 2), (lo - 1, 2), (hi - 1, 2)]:
            with self.subTest(va=va, n=n):
                with self.assertRaisesRegex(ValueError, 'outside .text'):
                    read(va, n)
        off = text['offset']
        self.assertEqual(read(lo, 2), image[off:off + 2])
        self.assertEqual(read(hi - 2, 2), image[off + text['size'] - 2:off + text['size']])


if __name__ == '__main__':
    unittest.main()
