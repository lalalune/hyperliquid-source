"""Exact-shape controls for range parsing in tools/node115_lu_opt_groups61_64_leaves.py.

Importing the verifier is avoided: the test extracts the range
helpers via AST.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAMES = {'num', 'collect_ranges'}


def load_helpers():
    source = (ROOT / 'tools' / 'node115_lu_opt_groups61_64_leaves.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    body = [node for node in tree.body
            if (isinstance(node, ast.FunctionDef) and node.name in NAMES)
            or (isinstance(node, ast.Assign)
                and getattr(node.targets[0], 'id', '') == 'SKIP_KEYS')]
    namespace = {}
    exec(compile(ast.Module(body=body, type_ignores=[]),
                 'node115_lu_opt_groups61_64_leaves.py', 'exec'), namespace)
    return namespace


class RangeExactTests(unittest.TestCase):
    def test_range_bounds_exact_int_or_hex_str(self):
        collect_ranges = load_helpers()['collect_ranges']
        # Bool/float/None bounds passed through unchecked before the
        # fix, so a malformed records range entered the range list
        # and could compare as a plausible range.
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
    def test_cited_only_and_nested_exhibit_ranges(self):
        collect_ranges = load_helpers()['collect_ranges']
        # Cited-only metadata is not a prior claim, while ranges nested
        # inside an exhibit item (nested windows / nested dicts) and
        # top-level list records are real prior claims. Before the fix
        # the cited range was collected and the nested ones were missed,
        # so disjointness could both false-fail and false-pass.
        out = []
        collect_ranges({
            'cited_only_not_claimed': {
                'exhibits': [{'range': ['0x1000', '0x2000']}]},
            'exhibits': [{'name': 'outer', 'range': ['0x3000', '0x4000'],
                          'windows': [{'start': '0x5000', 'end': '0x6000'}],
                          'detail': {'start': '0x7000', 'end': '0x8000'}}],
        }, out)
        self.assertEqual(sorted(out), [(0x3000, 0x4000), (0x5000, 0x6000),
                                       (0x7000, 0x8000)])
        out = []
        collect_ranges([{'name': 'top', 'range': ['0x9000', '0xa000']}],
                       out)
        self.assertEqual(out, [(0x9000, 0xa000)])


if __name__ == '__main__':
    unittest.main()
