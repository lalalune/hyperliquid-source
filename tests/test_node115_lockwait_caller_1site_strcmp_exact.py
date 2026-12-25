"""Exact-shape controls for range parsing in tools/node115_lockwait_caller_1site_strcmp.py.

Importing the verifier is avoided: the test extracts the range
helpers via AST.
"""
import ast
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAMES = {'parse_int', 'parse_range', 'collect_ranges'}


def load_helpers():
    source = (ROOT / 'tools' / 'node115_lockwait_caller_1site_strcmp.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    body = [node for node in tree.body
            if (isinstance(node, ast.FunctionDef) and node.name in NAMES)
            or (isinstance(node, ast.Assign)
                and getattr(node.targets[0], 'id', '')
                in ('SKIP_KEYS', 'PAIR_KEYS'))]
    namespace = {'re': re}
    exec(compile(ast.Module(body=body, type_ignores=[]),
                 'node115_lockwait_caller_1site_strcmp.py', 'exec'), namespace)
    return namespace


class RangeExactTests(unittest.TestCase):
    def test_range_bounds_exact_int_or_hex_str(self):
        collect_ranges = load_helpers()['collect_ranges']
        for entry in [{'range': [True, 0x2000]}, {'range': [4096.9, 8192]},
                      {'range': [None, 0x2000]}, {'range': [0x1000, False]}]:
            with self.subTest(entry=entry):
                out, skipped = [], []
                collect_ranges({'exhibits': [entry]}, out, skipped)
                self.assertEqual(out, [])
                self.assertEqual(skipped, [('range', 'bad-range')])
        # start/end pairs keep the existing skipped-on-error path,
        # but a bool/float bound must not be collected as an int.
        for entry in [{'start': True, 'end': 0x2000},
                      {'start': 4096.9, 'end': 8192},
                      {'start': None, 'end': 0x2000}]:
            with self.subTest(entry=entry):
                out, skipped = [], []
                collect_ranges({'exhibits': [entry]}, out, skipped)
                self.assertEqual(out, [])
                self.assertEqual(skipped, [('start', 'end')])
        for entry, expected in [
                ({'range': ['0x1000', '0x2000']}, (0x1000, 0x2000)),
                ({'range': '0x1000..0x2000'}, (0x1000, 0x2000)),
                ({'range': [0x1000, 0x2000]}, (0x1000, 0x2000)),
                ({'start': '0x1000', 'end': 0x2000}, (0x1000, 0x2000))]:
            out, skipped = [], []
            collect_ranges({'exhibits': [entry]}, out, skipped)
            self.assertEqual(out, [expected])


if __name__ == '__main__':
    unittest.main()
