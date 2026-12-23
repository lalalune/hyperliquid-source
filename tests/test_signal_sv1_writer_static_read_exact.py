"""Exact-operand controls for Elf.read() in tools/signal_sv1_writer_static.py.

Importing the verifier is avoided: the test extracts the Elf class via AST
and builds an instance without __init__, with one file-backed segment.
"""
import ast
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_elf():
    source = (ROOT / 'tools' / 'signal_sv1_writer_static.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    body = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'Elf']
    ns = {'struct': struct}
    exec(compile(ast.Module(body=body, type_ignores=[]),
                 'signal_sv1_writer_static.py', 'exec'), ns)
    elf = ns['Elf'].__new__(ns['Elf'])
    elf.data = bytes(range(16))
    elf.segs = [(0x1000, 0, 16)]
    return elf


class ExactOperandTests(unittest.TestCase):
    def test_read_requires_exact_operands(self):
        elf = load_elf()
        bad = [(True, 4), (0x1000, True), (0x1000, -1), (0x1000, 0),
               (4096.0, 4), (0x1000, 4.0)]
        for args in bad:
            with self.subTest(args=args):
                with self.assertRaisesRegex(ValueError, 'exact'):
                    elf.read(*args)
        for args in [(0x2000, 4), (0x100e, 4)]:
            with self.subTest(args=args):
                with self.assertRaisesRegex(ValueError, 'unmapped'):
                    elf.read(*args)
        self.assertEqual(elf.read(0x1000, 4), bytes([0, 1, 2, 3]))


if __name__ == '__main__':
    unittest.main()
