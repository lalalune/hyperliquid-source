"""writable-file-writer-writebufferedwithchecksum115-census-json-duplicate-key: evidence JSON must reject duplicated keys."""
import ast
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'tools/writable_file_writer_writebufferedwithchecksum115.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertEqual(src.count('object_pairs_hook=_strict_object_pairs_216_2234'), 5)
        tree = ast.parse(src)
        fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == '_strict_object_pairs_216_2234')
        ns = {}
        exec(compile(ast.Module(body=[fn], type_ignores=[]), '<helper>', 'exec'), ns)
        self.assertEqual(ns['_strict_object_pairs_216_2234']([('a', 1), ('b', 2)]), {'a': 1, 'b': 2})
        with self.assertRaises(ValueError):
            ns['_strict_object_pairs_216_2234']([('a', 1), ('a', 1)])
if __name__ == "__main__":
    unittest.main()
