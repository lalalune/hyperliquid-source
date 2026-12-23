"""Exact-shape controls for check() in tools/node115_lu_slotinsert.py.

check() used to be a closure over main()'s data/va_to_off/fail; it is now a
module function that reads the pinned node #115 binary through the validated
reader, so the test imports the module, records fail() and uses real .text bytes.
"""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_tool():
    """Import the verifier (main() runs only under __main__) so its
    read helpers are the ones the function under test calls."""
    spec = importlib.util.spec_from_file_location(
        'node115_lu_slotinsert_under_test', ROOT / 'tools' / 'node115_lu_slotinsert.py')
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


class CheckExactTests(unittest.TestCase):
    def test_check_exact_va_want_label(self):
        tool = load_tool()
        fails = []

        def fail(msg):
            fails.append(msg)
            raise SystemExit(msg)

        tool.fail = fail
        check = tool.check
        image, text = text_section()
        lo, off = text['address'], text['offset']
        head = image[off:off + 4]
        # Empty want passed vacuously at any va before the fix.
        with self.assertRaisesRegex(TypeError, 'non-empty exact bytes'):
            check(0x9999, b'', 'empty')
        for bad_want in ('f30f', bytearray(b'\xf3'), None):
            with self.subTest(want=bad_want):
                with self.assertRaisesRegex(TypeError, 'non-empty exact bytes'):
                    check(lo, bad_want, 'entry')
        for bad_va in (True, hex(lo), float(lo), None):
            with self.subTest(va=bad_va):
                with self.assertRaisesRegex(TypeError, 'exact int va'):
                    check(bad_va, head[:1], 'entry')
        with self.assertRaisesRegex(TypeError, 'exact str label'):
            check(lo, head, 123)
        with self.assertRaisesRegex(ValueError, 'outside .text'):
            check(lo - 1, head, 'below')
        self.assertEqual(fails, [])
        check(lo, head, 'entry')
        self.assertEqual(fails, [])
        bad = bytes([head[0] ^ 0xff])
        with self.assertRaises(SystemExit):
            check(lo, bad, 'mismatch')
        self.assertEqual(fails, ['mismatch at %#x: %s != %s' % (lo, head[:1].hex(), bad.hex())])


if __name__ == '__main__':
    unittest.main()
