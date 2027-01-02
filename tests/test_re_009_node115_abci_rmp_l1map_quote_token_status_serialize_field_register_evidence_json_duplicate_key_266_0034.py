"""re-009-node115-abci-rmp-l1map-quote-token-status-serialize-field-register-evidence-json-duplicate-key: evidence JSON check passes with a duplicated JSON key."""
import ast
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-abci-rmp-l1map-quote-token-status-serialize-field/register.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('object_pairs_hook=_strict_object_pairs_266_0034', src)
        tree = ast.parse(src)
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ('load', 'loads') and isinstance(n.func.value, ast.Name) and n.func.value.id == 'json']
        self.assertTrue(calls)
        for c in calls:
            self.assertTrue(any(k.arg == 'object_pairs_hook' for k in c.keywords))
        fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == '_strict_object_pairs_266_0034')
        ns = {}
        exec(compile(ast.Module(body=[fn], type_ignores=[]), '<helper>', 'exec'), ns)
        self.assertEqual(ns['_strict_object_pairs_266_0034']([('a', 1), ('b', 2)]), {'a': 1, 'b': 2})
        with self.assertRaises(ValueError):
            ns['_strict_object_pairs_266_0034']([('a', 1), ('a', 1)])
if __name__ == "__main__":
    unittest.main()
