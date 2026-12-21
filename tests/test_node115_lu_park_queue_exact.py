"""Exact-shape controls for va2off() in tools/node115_lu_park_queue.py.

Importing the verifier is avoided: the test extracts va2off() via AST and
supplies the section constants / fail() it closes over at module level.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_va2off():
    source = (ROOT / 'tools' / 'node115_lu_park_queue.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == 'va2off':
            fails = []

            def fail(msg):
                fails.append(msg)
                raise SystemExit(msg)

            namespace = {
                'TEXT_VA': 0x1419300, 'TEXT_OFF': 0x1418300,
                'TEXT_SIZE': 0x4FD7700, 'fail': fail,
            }
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         'node115_lu_park_queue.py', 'exec'), namespace)
            return namespace['va2off'], fails
    raise AssertionError('va2off() not found')


class Va2OffExactTests(unittest.TestCase):
    def test_va2off_exact_int_va(self):
        va2off, fails = load_va2off()
        # A float va in .text previously returned a float offset; bool/str
        # fell through to the hex(va) failure path.
        for bad in (True, 0x1419300 + 0.5, '0x1419300', None):
            with self.subTest(va=bad):
                with self.assertRaisesRegex(TypeError, 'exact int va'):
                    va2off(bad)
        self.assertEqual(fails, [])
        self.assertEqual(va2off(0x1419300), 0x1419300 - 0x1000)
        self.assertEqual(va2off(0x430400), 0x430400)
        with self.assertRaises(SystemExit):
            va2off(0x1000)
        self.assertEqual(fails, ['VA out of mapped sections: 0x1000'])


if __name__ == '__main__':
    unittest.main()
