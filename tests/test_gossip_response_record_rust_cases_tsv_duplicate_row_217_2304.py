"""gossip-response-record-rust-cases-tsv-duplicate-row: duplicate/drop evidence must be rejected."""
import ast
import re
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'tools/gossip_response_record_rust.py'
def _extract(name, extra=None):
    src = TARGET.read_text(encoding='utf-8')
    tree = ast.parse(src)
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name)
    ns = {'re': re}
    ns.update(extra or {})
    exec(compile(ast.Module(body=[fn], type_ignores=[]), '<fn>', 'exec'), ns)
    return ns[name]
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        fn = _extract('_exact_cases_217_2304')
        rows = [['0', '0', '0', '0', 'a'], ['1', '0', '0', '0', 'b']]
        self.assertEqual(fn(rows, expected=2), rows)
        with self.assertRaises(AssertionError):
            fn([rows[0], rows[0]], expected=2)
        with self.assertRaises(AssertionError):
            fn([rows[0]], expected=2)
        with self.assertRaises(AssertionError):
            fn([rows[0] + ['extra'], rows[1]], expected=2)
if __name__ == "__main__":
    unittest.main()
