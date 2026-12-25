"""Exact-shape controls for toff() in tools/node115_prof_thread_leaves_bin.py.

Extracts only the toff() definition via AST instead of importing
the verifier module.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_toff():
    source = (ROOT / 'tools' / 'node115_prof_thread_leaves_bin.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == 'toff':
            namespace = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         'node115_prof_thread_leaves_bin.py', 'exec'), namespace)
            return namespace['toff']
    raise AssertionError('toff() not found')


class ToffExactTests(unittest.TestCase):
    def test_exact_shape(self):
        toff = load_toff()
        class IntSub(int):
            pass
        for va in (True, False, 1.0, '0x1000', None, IntSub(0x1000)):
            with self.subTest(va=va):
                with self.assertRaisesRegex(TypeError, 'exact int va'):
                    toff(va)
        self.assertEqual(toff(0x1000), 0)
        self.assertEqual(toff(0x2000), 0x1000)


if __name__ == '__main__':
    unittest.main()
