"""Exact-shape controls for range parsing in tools/node115_lu_opt_groups16_20_leaves.py.

Importing the verifier is avoided: the test extracts the range
helpers via AST.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAMES = {'_range_num', 'parse_range_value', 'collect_ranges'}


def load_helpers():
    source = (ROOT / 'tools' / 'node115_lu_opt_groups16_20_leaves.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    body = [node for node in tree.body
            if (isinstance(node, ast.FunctionDef) and node.name in NAMES)
            or (isinstance(node, ast.Assign)
                and getattr(node.targets[0], 'id', '') == 'SKIP_KEYS')]
    namespace = {}
    exec(compile(ast.Module(body=body, type_ignores=[]),
                 'node115_lu_opt_groups16_20_leaves.py', 'exec'), namespace)
    return namespace


class RangeExactTests(unittest.TestCase):
    def test_range_bounds_exact_int_or_hex_str(self):
        helpers = load_helpers()
        parse_range_value = helpers['parse_range_value']
        collect_ranges = helpers['collect_ranges']
        # int(x) truncated floats and coerced bools before the fix, so
        # a malformed records range became a plausible range.
        for value in [[True, 0x2000], [4096.9, 8192.9], [None, 0x2000],
                      [0x1000, False]]:
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, 'exact int'):
                    parse_range_value(value)
        out = []
        with self.assertRaisesRegex(ValueError, 'exact int'):
            collect_ranges({'exhibits': [{'start': 4096.9, 'end': 8192}]}, out)
        self.assertEqual(parse_range_value([0x1000, 0x2000]), (0x1000, 0x2000))
        self.assertEqual(parse_range_value(['0x1000', '0x2000']), (0x1000, 0x2000))
        self.assertEqual(parse_range_value('0x1000..0x2000'), (0x1000, 0x2000))
        out = []
        collect_ranges({'exhibits': [{'start': '0x1000', 'end': 0x2000}]}, out)
        self.assertEqual(out, [(0x1000, 0x2000)])

    def test_collect_ranges_bounds_exact_int_or_hex_str(self):
        collect_ranges = load_helpers()['collect_ranges']
        # Bool bounds passed through unchecked before the fix (bool is
        # an int subclass) and float/None bounds crashed bare or were
        # silently dropped, so a malformed range could compare as a
        # plausible range or vanish from the disjointness check.
        for entry in [{'range': [True, 0x2000]}, {'range': [4096.9, 8192.9]},
                      {'range': [None, 0x2000]}, {'range': [0x1000, False]},
                      {'start': 4096.9, 'end': 8192},
                      {'start': None, 'end': 0x2000},
                      {'start': True, 'end': 0x2000}]:
            with self.subTest(entry=entry):
                out = []
                with self.assertRaisesRegex(ValueError, 'exact int'):
                    collect_ranges({'exhibits': [entry]}, out)
        for entry, expected in [
                ({'range': [0x1000, 0x2000]}, (0x1000, 0x2000)),
                ({'range': ['0x1000', '0x2000']}, (0x1000, 0x2000)),
                ({'range': '0x1000..0x2000'}, (0x1000, 0x2000)),
                ({'start': '0x1000', 'end': 0x2000}, (0x1000, 0x2000))]:
            out = []
            collect_ranges({'exhibits': [entry]}, out)
            self.assertEqual(out, [expected])


if __name__ == '__main__':
    unittest.main()
