"""Exact-bytes controls for raw_section_headers() in tools/error_vtable.py.

Importing the verifier is avoided: the test extracts the function via AST.
"""
import ast
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_fn():
    source = (ROOT / 'tools' / 'error_vtable.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    body = [n for n in tree.body if isinstance(n, ast.FunctionDef)
            and n.name == 'raw_section_headers']
    ns = {'struct': struct}
    exec(compile(ast.Module(body=body, type_ignores=[]), 'error_vtable.py', 'exec'), ns)
    return ns['raw_section_headers']


def synthetic():
    hdr = bytearray(64)
    struct.pack_into('<Q', hdr, 40, 64)
    struct.pack_into('<HH', hdr, 58, 64, 2)
    return bytes(hdr) + bytes(64) + struct.pack(
        '<IIQQQQIIQQ', 1, 3, 0, 0x1000, 64, 16, 0, 0, 1, 0)


class ExactBytesTests(unittest.TestCase):
    def test_requires_exact_bytes(self):
        fn = load_fn()
        data = synthetic()

        class SubBytes(bytes):
            pass

        for image in (bytearray(data), SubBytes(data), memoryview(data)):
            with self.subTest(image=type(image).__name__):
                with self.assertRaisesRegex(ValueError, 'exact bytes'):
                    fn(image)
        rows = fn(data)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1]['address'], 0x1000)


if __name__ == '__main__':
    unittest.main()
