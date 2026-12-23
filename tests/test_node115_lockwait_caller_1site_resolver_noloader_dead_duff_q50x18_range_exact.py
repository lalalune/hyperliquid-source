"""Exact-shape controls for range parsing in tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py.

Importing the verifier is avoided: the test extracts the range
helpers via AST. A malformed recorded range must be skipped by
collect_ranges instead of crashing it or being collected as a
plausible (reversed/coerced) range.
"""
import ast
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAMES = {'parse_int', 'parse_range', 'collect_ranges'}


def load_helpers():
    source = (ROOT / 'tools' / 'node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    body = [node for node in tree.body
            if (isinstance(node, ast.FunctionDef) and node.name in NAMES)
            or (isinstance(node, ast.Assign)
                and getattr(node.targets[0], 'id', '')
                in ('SKIP_KEYS', 'PAIR_KEYS'))]
    namespace = {'re': re}
    exec(compile(ast.Module(body=body, type_ignores=[]),
                 'node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py', 'exec'), namespace)
    return namespace


class RangeExactTests(unittest.TestCase):
    def test_valid_ranges(self):
        parse_range = load_helpers()['parse_range']
        self.assertEqual(parse_range('0x1000..0x2000'), (0x1000, 0x2000))
        self.assertEqual(parse_range('0x1000..0x1010 (16 bytes)'),
                         (0x1000, 0x1010))
        self.assertEqual(parse_range([0x1000, 0x2000]), (0x1000, 0x2000))
        self.assertEqual(parse_range(['0x1000', '0x2000']),
                         (0x1000, 0x2000))

    def test_malformed_ranges_rejected(self):
        parse_range = load_helpers()['parse_range']

        class StrSub(str):
            pass

        class ListSub(list):
            pass

        for bad in ('0x2000..0x1000', '0x1000..0x1000',
                    '-0x1000..0x2000', '0x1_000..0x2000',
                    '1000..2000', '0x1000..0x2000..0x3000',
                    'garbage..more', '0x1000..0x1010 (15 bytes)',
                    StrSub('0x1000..0x2000'), ListSub([0x1000, 0x2000]),
                    (0x1000, 0x2000), [True, 0x2000], [4096.9, 8192],
                    [-1, 0x2000], [None, 0x2000], None, 0x1000,
                    {'range': '0x1000..0x2000'}):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    parse_range(bad)

    def test_collect_skips_bad_range(self):
        collect_ranges = load_helpers()['collect_ranges']
        out, skipped = [], []
        collect_ranges({'exhibits': [{'range': 'garbage..more'},
                                      {'range': '0x2000..0x1000'},
                                      {'range': '0x1000..0x2000'}]},
                       out, skipped)
        self.assertEqual(out, [(0x1000, 0x2000)])
        self.assertEqual(skipped, [('range', 'bad-range'),
                                   ('range', 'bad-range')])
        out, skipped = [], []
        collect_ranges({'exhibits': [{'start': True, 'end': 0x2000}]},
                       out, skipped)
        self.assertEqual(out, [])
        self.assertEqual(skipped, [('start', 'end')])


if __name__ == '__main__':
    unittest.main()
