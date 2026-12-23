"""Exact-bytes controls for read() in tools/abci_snapshot_handoff115.py.

Importing the verifier is avoided: the test extracts read() and its
file_range/_exact_field helpers via AST.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_read():
    source = (ROOT / 'tools' / 'abci_snapshot_handoff115.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    names = {'read', 'file_range', '_exact_field'}
    body = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in names]
    ns = {}
    exec(compile(ast.Module(body=body, type_ignores=[]),
                 'abci_snapshot_handoff115.py', 'exec'), ns)
    return ns['read']


class ExactBytesTests(unittest.TestCase):
    def test_read_requires_exact_bytes(self):
        read = load_read()
        secs = [{'type': 1, 'address': 0x1000, 'offset': 0, 'size': 16}]
        data = bytes(range(16))

        class SubBytes(bytes):
            pass

        for image in (SubBytes(data), memoryview(data)):
            with self.subTest(image=type(image).__name__):
                with self.assertRaisesRegex(ValueError, 'exact bytes'):
                    read(image, secs, 0x1000, 4)
        # Corruption controls pass a mutable bytearray image.
        for image in (data, bytearray(data)):
            self.assertEqual(read(image, secs, 0x1000, 4), bytes([0, 1, 2, 3]))


if __name__ == '__main__':
    unittest.main()
