"""Exact-shape controls for parse_range() in tools/bit9_f2_trace_static.py.

Extracts only the parse_range() definition via AST instead of importing
the verifier module.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_parse_range():
    source = (ROOT / 'tools' / 'bit9_f2_trace_static.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == 'parse_range':
            namespace = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         'bit9_f2_trace_static.py', 'exec'), namespace)
            return namespace['parse_range']
    raise AssertionError('parse_range() not found')


class ParseRangeExactTests(unittest.TestCase):
    def test_exact_shape(self):
        parse_range = load_parse_range()
        class StrSub(str):
            pass
        for text in (StrSub('0x1000..0x2000'), b'0x1000..0x2000',
                     None, 0x1000, '0x1000', '0x1000..0x2000..0x3000'):
            with self.subTest(text=text):
                with self.assertRaisesRegex(ValueError, 'parse_range'):
                    parse_range(text)
        self.assertEqual(parse_range('0x1000..0x2000'), (0x1000, 0x2000))


if __name__ == '__main__':
    unittest.main()
