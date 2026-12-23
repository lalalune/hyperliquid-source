"""Exact-shape controls for range parsing in tools/node115_lu_miss_caller_2site_ctypescan.py.

Importing the verifier is avoided: the test extracts the range
helpers via AST.
"""
"""Exact-shape controls for toff() in tools/node115_lu_miss_caller_2site_ctypescan.py.

Importing the verifier is avoided: the test extracts the top-level
toff() definition via AST.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAMES = {'parse_int', 'parse_range', 'collect_ranges'}


def load_helpers():
    source = (ROOT / 'tools' / 'node115_lu_miss_caller_2site_ctypescan.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    body = [node for node in tree.body
            if (isinstance(node, ast.FunctionDef) and node.name in NAMES)
            or (isinstance(node, ast.Assign)
                and getattr(node.targets[0], 'id', '')
                in ('SKIP_KEYS', 'PAIR_KEYS'))]
    namespace = {}
    exec(compile(ast.Module(body=body, type_ignores=[]),
                 'node115_lu_miss_caller_2site_ctypescan.py', 'exec'), namespace)
    return namespace


def load_toff():
    source = (ROOT / 'tools' / 'node115_lu_miss_caller_2site_ctypescan.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == 'toff':
            namespace = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         'node115_lu_miss_caller_2site_ctypescan.py', 'exec'), namespace)
            return namespace['toff']
    raise AssertionError('toff() not found')


class ToffExactTests(unittest.TestCase):
    def test_toff_exact_int_va(self):
        toff = load_toff()
        # Bool/below-base va returned a negative offset before the
        # fix (slices wrap from the end); float va returned float.
        for va in [True, float(0x1010), '0x1010', None]:
            with self.subTest(va=va):
                with self.assertRaisesRegex(TypeError, 'exact int va'):
                    toff(va)
        with self.assertRaisesRegex(ValueError, 'below .text base'):
            toff(0x500)
        self.assertEqual(toff(0x1000), 0)
        self.assertEqual(toff(0x1010), 0x10)


class RangeExactTests(unittest.TestCase):
    def test_range_bounds_exact_int_or_hex_str(self):
        collect_ranges = load_helpers()['collect_ranges']
        for entry in [{'range': [True, 0x2000]}, {'range': [4096.9, 8192]},
                      {'range': [None, 0x2000]}, {'range': [0x1000, False]}]:
            with self.subTest(entry=entry):
                out, skipped = [], []
                with self.assertRaisesRegex(ValueError, 'exact int'):
                    collect_ranges({'exhibits': [entry]}, out, skipped)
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
