"""Exact-argument controls for read_va() in tools/output_setter_state_115.py.

The verifier is not imported: read_va() is extracted by AST and given a
one-section table, so no target image is needed.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = bytes(range(0x40))
SECTION = {'type': 1, 'address': 0x1000, 'size': 0x10, 'offset': 0x20}


def load():
    source = (ROOT / 'tools' / 'output_setter_state_115.py').read_text(encoding='utf-8')
    for node in ast.parse(source).body:
        if isinstance(node, ast.FunctionDef) and node.name == 'read_va':
            namespace = {'sections': lambda data: [dict(SECTION)], 'hx': hex}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         'output_setter_state_115.py', 'exec'), namespace)
            return namespace['read_va']
    raise AssertionError('read_va() not found')


class ReadExactTests(unittest.TestCase):
    def test_refuses_inexact_address_and_size(self):
        read = load()
        for va, size in ((True, 1), (0x1000, True), (4096.5, 4),
                       ('0x1000', 4), (0x1000, 4.0), (None, 4)):
            with self.subTest(va=va, size=size):
                with self.assertRaisesRegex(TypeError, 'exact int'):
                    read(DATA, va, size)

    def test_refuses_empty_and_negative_size(self):
        read = load()
        # 0x1014 lies past the section end 0x1010; -4 used to pass the
        # range test and return no bytes.
        for va, size in ((0x1014, -4), (0x1000, -1), (0x1000, 0)):
            with self.subTest(va=va, size=size):
                with self.assertRaisesRegex(ValueError, 'positive'):
                    read(DATA, va, size)

    def test_valid_reads_are_unchanged(self):
        read = load()
        self.assertEqual(read(DATA, 0x1004, 4), DATA[0x24:0x28])
        with self.assertRaises(ValueError):
            read(DATA, 0x100e, 4)
        with self.assertRaises(ValueError):
            read(DATA, 0x2000, 4)


if __name__ == '__main__':
    unittest.main()
