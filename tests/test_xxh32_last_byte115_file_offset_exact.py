"""Exact-argument controls for file_offset() in tools/xxh32_last_byte115.py.

The verifier is not imported: file_offset() is extracted by AST and run on a
one-section layout, so no target image is needed.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = {'.x': {'name': '.x', 'type': 1, 'flags': 6, 'address': 0x1000, 'size': 0x10, 'offset': 0x20}}


def demand(condition, message):
    if not condition:
        raise ValueError(message)


def load():
    source = (ROOT / 'tools' / 'xxh32_last_byte115.py').read_text(encoding='utf-8')
    for node in ast.parse(source).body:
        if isinstance(node, ast.FunctionDef) and node.name == 'file_offset':
            namespace = {'demand': demand}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         'xxh32_last_byte115.py', 'exec'), namespace)
            return namespace['file_offset']
    raise AssertionError('file_offset() not found')


def offset_of(result):
    return result[1] if type(result) is tuple else result


class OffsetExactTests(unittest.TestCase):
    def test_refuses_inexact_address(self):
        fn = load()
        for va in (True, 4096.5, '0x1000', None):
            with self.subTest(va=va):
                with self.assertRaisesRegex(TypeError, 'exact int'):
                    offset_of(fn(FIXTURE, va, 4))

    def test_refuses_inexact_size(self):
        fn = load()
        for size in (True, 4.0, '4', None):
            with self.subTest(size=size):
                with self.assertRaisesRegex(TypeError, 'exact int'):
                    offset_of(fn(FIXTURE, 0x1000, size))

    def test_refuses_empty_and_negative_size(self):
        fn = load()
        # 0x1014 lies past the section end 0x1010.
        for va, size in ((0x1014, -4), (0x1000, -1), (0x1000, 0)):
            with self.subTest(va=va, size=size):
                with self.assertRaisesRegex(ValueError, 'positive'):
                    offset_of(fn(FIXTURE, va, size))

    def test_valid_offsets_are_unchanged(self):
        fn = load()
        self.assertEqual(offset_of(fn(FIXTURE, 0x1004, 4)), 0x24)
        self.assertEqual(offset_of(fn(FIXTURE, 0x1000, 4)), 0x20)
        with self.assertRaises(ValueError):
            offset_of(fn(FIXTURE, 0x2000, 4))


if __name__ == '__main__':
    unittest.main()
