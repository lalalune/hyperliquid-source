"""Exact-argument controls for va2off() in tools/timeout_cache_count148_owner_static.py.

The verifier is not imported: va2off() is extracted by AST and run on a
one-section layout, so no target image is needed.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = [(0x1000, 0x20, 0x10)]


def demand(condition, message):
    if not condition:
        raise ValueError(message)


def load():
    source = (ROOT / 'tools' / 'timeout_cache_count148_owner_static.py').read_text(encoding='utf-8')
    for node in ast.parse(source).body:
        if isinstance(node, ast.FunctionDef) and node.name == 'va2off':
            namespace = {'demand': demand}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         'timeout_cache_count148_owner_static.py', 'exec'), namespace)
            return namespace['va2off']
    raise AssertionError('va2off() not found')


def offset_of(result):
    return result[1] if type(result) is tuple else result


class OffsetExactTests(unittest.TestCase):
    def test_refuses_inexact_address(self):
        fn = load()
        for va in (True, 4096.5, '0x1000', None):
            with self.subTest(va=va):
                with self.assertRaisesRegex(TypeError, 'exact int'):
                    offset_of(fn(FIXTURE, va))

    def test_valid_offsets_are_unchanged(self):
        fn = load()
        self.assertEqual(offset_of(fn(FIXTURE, 0x1004)), 0x24)
        self.assertEqual(offset_of(fn(FIXTURE, 0x1000)), 0x20)
        with self.assertRaises(ValueError):
            offset_of(fn(FIXTURE, 0x2000))


if __name__ == '__main__':
    unittest.main()
