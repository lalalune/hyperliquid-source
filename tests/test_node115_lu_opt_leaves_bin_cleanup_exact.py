"""Exact-shape controls for range parsing in tools/node115_lu_opt_leaves_bin_cleanup.py.

Importing the verifier is avoided: the test extracts the range
helpers via AST.
"""
import ast
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAMES = {'collect_ranges'}


def load_helpers():
    source = (ROOT / 'tools' / 'node115_lu_opt_leaves_bin_cleanup.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    body = [node for node in tree.body
            if (isinstance(node, ast.FunctionDef) and node.name in NAMES)
            or (isinstance(node, ast.Assign)
                and getattr(node.targets[0], 'id', '') == 'SKIP_KEYS')]
    namespace = {'re': re}
    exec(compile(ast.Module(body=body, type_ignores=[]),
                 'node115_lu_opt_leaves_bin_cleanup.py', 'exec'), namespace)
    return namespace


class RangeExactTests(unittest.TestCase):
    def test_bool_bounds_not_collected_as_ranges(self):
        collect_ranges = load_helpers()['collect_ranges']
        # Bool is an int subclass, so [True, end] and start=True were
        # collected as the plausible range (1, end) before the fix.
        for doc in [{'exhibits': [[True, 0x2000]]},
                    {'exhibits': [[0x1000, False]]},
                    {'exhibits': [{'start': True, 'end': 0x2000}]},
                    {'exhibits': [{'start': 0x1000, 'end': False}]}]:
            with self.subTest(doc=doc):
                out = []
                collect_ranges(doc, out)
                self.assertEqual(out, [])
        for doc, expected in [
                ({'exhibits': [[0x1000, 0x2000]]}, (0x1000, 0x2000)),
                ({'exhibits': [{'start': 0x1000, 'end': 0x2000}]},
                 (0x1000, 0x2000)),
                ({'exhibits': [{'range': '0x1000..0x2000'}]},
                 (0x1000, 0x2000))]:
            out = []
            collect_ranges(doc, out)
            self.assertEqual(out, [expected])


if __name__ == '__main__':
    unittest.main()
