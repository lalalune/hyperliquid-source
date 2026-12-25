"""Exact-operand controls for read() in tools/chain_entry_insert_static.py.

Importing the verifier is avoided: the test extracts read() via AST and
stubs sections() with one file-backed section.
"""
"""Exact-argument controls for read() in tools/chain_entry_insert_static.py.

The verifier is not imported: read() is extracted by AST and given a
one-section table, so no target image is needed.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_read():
    source = (ROOT / 'tools' / 'chain_entry_insert_static.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    body = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'read']
    ns = {'sections': lambda data: [
        {'type': 1, 'address': 0x1000, 'offset': 0, 'size': 16}]}
    exec(compile(ast.Module(body=body, type_ignores=[]),
                 'chain_entry_insert_static.py', 'exec'), ns)
    return ns['read']
DATA = bytes(range(0x40))
SECTION = {'type': 1, 'address': 0x1000, 'size': 0x10, 'offset': 0x20}


def load():
    source = (ROOT / 'tools' / 'chain_entry_insert_static.py').read_text(encoding='utf-8')
    for node in ast.parse(source).body:
        if isinstance(node, ast.FunctionDef) and node.name == 'read':
            namespace = {'sections': lambda data: [dict(SECTION)], 'hx': hex}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         'chain_entry_insert_static.py', 'exec'), namespace)
            return namespace['read']
    raise AssertionError('read() not found')


class ReadExactTests(unittest.TestCase):
    def test_refuses_inexact_address_and_size(self):
        read = load()
        for va, n in ((True, 1), (0x1000, True), (4096.5, 4),
                       ('0x1000', 4), (0x1000, 4.0), (None, 4)):
            with self.subTest(va=va, n=n):
                with self.assertRaisesRegex(TypeError, 'exact int'):
                    read(DATA, va, n)

    def test_refuses_empty_and_negative_size(self):
        read = load()
        # 0x1014 lies past the section end 0x1010; -4 used to pass the
        # range test and return no bytes.
        for va, n in ((0x1014, -4), (0x1000, -1), (0x1000, 0)):
            with self.subTest(va=va, n=n):
                with self.assertRaisesRegex(ValueError, 'positive'):
                    read(DATA, va, n)

    def test_valid_reads_are_unchanged(self):
        read = load()
        self.assertEqual(read(DATA, 0x1004, 4), DATA[0x24:0x28])
        with self.assertRaises(ValueError):
            read(DATA, 0x100e, 4)
        with self.assertRaises(ValueError):
            read(DATA, 0x2000, 4)


class ExactOperandTests(unittest.TestCase):
    def test_read_requires_exact_operands(self):
        read = load_read()
        data = bytes(range(16))

        class SubBytes(bytes):
            pass

        # Inexact va/n types are TypeErrors, as in ReadExactTests above.
        bad = [(ValueError, 'exact', (bytearray(data), 0x1000, 4)),
               (ValueError, 'exact', (SubBytes(data), 0x1000, 4)),
               (TypeError, 'exact', (data, True, 4)),
               (TypeError, 'exact', (data, 0x1000, True)),
               (ValueError, 'positive', (data, 0x1000, -1)),
               (ValueError, 'positive', (data, 0x1000, 0)),
               (TypeError, 'exact', (data, 4096.0, 4)),
               (TypeError, 'exact', (data, 0x1000, 4.0))]
        for error, message, args in bad:
            with self.subTest(args=args[1:]):
                with self.assertRaisesRegex(error, message):
                    read(*args)
        self.assertEqual(read(data, 0x1000, 4), bytes([0, 1, 2, 3]))


if __name__ == '__main__':
    unittest.main()
