"""Regression: strict JSON + newline-only evidence split (helpers extracted by AST; module needs #115 packet deps to import)."""
import ast, json, unittest
from pathlib import Path
SRC = Path(__file__).with_name('sync_without_flush115.py').read_text(encoding='utf-8')
NS = {'json': json}
for node in ast.parse(SRC).body:
    if isinstance(node, ast.FunctionDef) and node.name in ('_strict_json_loads', '_evidence_lines'):
        exec(compile(ast.Module([node], []), '<helper>', 'exec'), NS)
class Both(unittest.TestCase):
    def test_helpers_present(self):
        self.assertIn('_strict_json_loads', NS); self.assertIn('_evidence_lines', NS)
    def test_dup(self):
        with self.assertRaises(ValueError): NS['_strict_json_loads']('{"a": 1, "a": 2}')
    def test_nonfinite(self):
        with self.assertRaises(ValueError): NS['_strict_json_loads']('{"a": NaN}')
    def test_lines(self):
        self.assertEqual(NS['_evidence_lines']("a\x0cb\nc\x85d"), ["a\x0cb", "c\x85d"])
    def test_call_sites(self):
        self.assertNotIn('json.loads(inputs_json)', SRC)
        self.assertNotIn('json.loads(expected_json)', SRC)
        self.assertNotIn('out2.splitlines()', SRC)
if __name__ == "__main__":
    unittest.main()
