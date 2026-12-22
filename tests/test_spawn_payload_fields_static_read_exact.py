"""Exact-operand controls for read() in tools/spawn_payload_fields_static.py.

Importing the verifier is avoided: the test extracts read() via AST and
stubs sections() with one file-backed segment.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_read():
    source = (ROOT / 'tools' / 'spawn_payload_fields_static.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    body = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'read']
    ns = {'sections': lambda data: [{'type': 1, 'address': 0x1000, 'offset': 0, 'size': 16}]}
    exec(compile(ast.Module(body=body, type_ignores=[]),
                 'spawn_payload_fields_static.py', 'exec'), ns)
    return ns['read']


class ExactOperandTests(unittest.TestCase):
    def test_read_requires_exact_operands(self):
        read = load_read()
        data = bytes(range(16))
        bad = [(True, data, 4), (0x1000, data, True), (0x1000, data, -1),
               (0x1000, data, 0), (4096.0, data, 4), (0x1000, data, 4.0),
               (0x1000, bytearray(data), 4)]
        for args in bad:
            with self.subTest(args=args):
                with self.assertRaisesRegex(ValueError, 'exact'):
                    read(*args)
        self.assertEqual(read(0x1000, data, 4), (0, bytes([0, 1, 2, 3])))
        self.assertEqual(read(0x100e, data), (14, bytes([14, 15])))


if __name__ == '__main__':
    unittest.main()
