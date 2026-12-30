"""re010-display-name-decision115-tsv-duplicate-row: duplicate/drop evidence must be rejected."""
import ast
import re
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'tools/re010_display_name_decision115.py'
def _extract(name, extra=None):
    src = TARGET.read_text(encoding='utf-8')
    tree = ast.parse(src)
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name)
    ns = {'re': re}
    ns.update(extra or {})
    exec(compile(ast.Module(body=[fn], type_ignores=[]), '<fn>', 'exec'), ns)
    return ns[name]
import importlib.util
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        spec = importlib.util.spec_from_file_location('tool_under_test', TARGET)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        mod.EXPECTED_VECTORS = 2
        head = 'length\tduplicate\tprior_rejection\tpredicted_path\touter_tag\tresult_word\tpredicted_mutation'
        r1 = '0\t0\t0\tempty\t14\t418\terase'
        r2 = '1\t0\t0\ttoo_short\t15\t227\tnone'
        self.assertEqual(mod.verify_vectors(head + '\n' + r1 + '\n' + r2 + '\n'), 2)
        with self.assertRaises(ValueError):
            mod.verify_vectors(head + '\n' + r1 + '\n' + r1 + '\n')
        with self.assertRaises(ValueError):
            mod.verify_vectors(head + '\n' + r1 + '\textra\n' + r2 + '\n')
if __name__ == "__main__":
    unittest.main()
