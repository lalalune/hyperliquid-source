"""Exact-shape controls for read_bytes() in tools/node115_lu_central_push.py.

Importing the verifier is avoided: the test extracts the read_bytes()
definition via AST and points BINARY at a temp file.
"""
import ast
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_read_bytes(binary):
    source = (ROOT / 'tools' / 'node115_lu_central_push.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == 'read_bytes':
            def fail(msg):
                raise SystemExit(msg)
            namespace = {'BINARY': binary, 'fail': fail}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         'node115_lu_central_push.py', 'exec'), namespace)
            return namespace['read_bytes']
    raise AssertionError('read_bytes() not found')


class ReadBytesExactTests(unittest.TestCase):
    def test_read_bytes_exact_va_n_bounds(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / 'bin'
            binary.write_bytes(b'abcdef')
            read_bytes = load_read_bytes(str(binary))
            # bool n aliased 1 and n<0 read to EOF before the fix;
            # va below 0x1000 raised a raw OSError from seek().
            for va, n in [(0x1000, 0), (0x1000, -1), (True, 1),
                          (0x1000, True), (float(0x1000), 1)]:
                with self.subTest(va=va, n=n):
                    with self.assertRaisesRegex(TypeError, 'exact int va'):
                        read_bytes(va, n)
            with self.assertRaisesRegex(ValueError, 'out of bounds'):
                read_bytes(0, 1)
            self.assertEqual(read_bytes(0x1000, 2), b'ab')


if __name__ == '__main__':
    unittest.main()
