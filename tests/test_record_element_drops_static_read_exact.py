"""Exact-operand controls for read() in tools/record_element_drops_static.py.

Importing the verifier is avoided: the test extracts read() via AST and
stubs sections()/check() with one file-backed section.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_read():
    source = (ROOT / 'tools' / 'record_element_drops_static.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    body = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'read']
    def check(condition, message):
        if not condition:
            raise ValueError(message)
    ns = {'sections': lambda data: [
        {'type': 1, 'address': 0x1000, 'offset': 0, 'size': 16}],
        'check': check}
    exec(compile(ast.Module(body=body, type_ignores=[]),
                 'record_element_drops_static.py', 'exec'), ns)
    return ns['read']


class ExactOperandTests(unittest.TestCase):
    def test_read_requires_exact_operands(self):
        read = load_read()
        data = bytes(range(16))

        class SubBytes(bytes):
            pass

        bad = [(bytearray(data), 0x1000, 4), (SubBytes(data), 0x1000, 4),
               (data, True, 4), (data, 0x1000, True), (data, 0x1000, -1),
               (data, 0x1000, 0), (data, 4096.0, 4), (data, 0x1000, 4.0)]
        for args in bad:
            with self.subTest(args=args):
                with self.assertRaisesRegex(ValueError, 'exact'):
                    read(*args)
        self.assertEqual(read(data, 0x1000, 4), (0, bytes([0, 1, 2, 3])))


if __name__ == '__main__':
    unittest.main()
