"""Exact-operand controls for read() in tools/book_order_unlink_static.py.

Importing the verifier is avoided: the test extracts read() via AST and
stubs require()/hx() with one file-backed section list.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_read():
    source = (ROOT / 'tools' / 'book_order_unlink_static.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    body = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'read']
    def require(condition, message):
        if not condition:
            raise ValueError(message)
    ns = {'require': require, 'hx': hex}
    exec(compile(ast.Module(body=body, type_ignores=[]),
                 'book_order_unlink_static.py', 'exec'), ns)
    return ns['read']


class ExactOperandTests(unittest.TestCase):
    def test_read_requires_exact_operands(self):
        read = load_read()
        data = bytes(range(16))
        secs = [{'type': 1, 'address': 0x1000, 'offset': 0, 'size': 16}]

        class SubBytes(bytes):
            pass

        class SubList(list):
            pass

        bad = [(bytearray(data), secs, 0x1000, 4),
               (SubBytes(data), secs, 0x1000, 4),
               (data, SubList(secs), 0x1000, 4),
               (data, tuple(secs), 0x1000, 4),
               (data, secs, True, 4), (data, secs, 0x1000, True),
               (data, secs, 0x1000, -1), (data, secs, 0x1000, 0),
               (data, secs, 4096.0, 4), (data, secs, 0x1000, 4.0)]
        for args in bad:
            with self.subTest(args=args[2:]):
                with self.assertRaisesRegex(ValueError, 'exact'):
                    read(*args)
        self.assertEqual(read(data, secs, 0x1000, 4), (0, bytes([0, 1, 2, 3])))


if __name__ == '__main__':
    unittest.main()
