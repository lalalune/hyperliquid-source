"""fix(re010-node115-action-dispatch-hash32-parse-44daf80-units-records-json-duplicate-key): records.json check passes with a duplicated JSON key."""
import ast
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-action-dispatch-hash32-parse-44daf80-units/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('object_pairs_hook=_strict_object_pairs_213_2104', src)
        tree = ast.parse(src)
        fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == '_strict_object_pairs_213_2104')
        ns = {}
        exec(compile(ast.Module(body=[fn], type_ignores=[]), '<helper>', 'exec'), ns)
        self.assertEqual(ns['_strict_object_pairs_213_2104']([('a', 1), ('b', 2)]), {'a': 1, 'b': 2})
        with self.assertRaises(ValueError):
            ns['_strict_object_pairs_213_2104']([('a', 1), ('a', 1)])
if __name__ == "__main__":
    unittest.main()
