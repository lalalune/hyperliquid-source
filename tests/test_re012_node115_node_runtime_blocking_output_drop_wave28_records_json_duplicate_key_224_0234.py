"""fix(re012-node115-node-runtime-blocking-output-drop-wave28-records-json-duplicate-key): records.json check passes with a duplicated JSON key."""
import ast
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-node-runtime-blocking-output-drop-wave28/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('object_pairs_hook=_strict_object_pairs_224_0234', src)
        tree = ast.parse(src)
        fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == '_strict_object_pairs_224_0234')
        ns = {}
        exec(compile(ast.Module(body=[fn], type_ignores=[]), '<helper>', 'exec'), ns)
        self.assertEqual(ns['_strict_object_pairs_224_0234']([('a', 1), ('b', 2)]), {'a': 1, 'b': 2})
        with self.assertRaises(ValueError):
            ns['_strict_object_pairs_224_0234']([('a', 1), ('a', 1)])
if __name__ == "__main__":
    unittest.main()
