"""re008-heartbeat-classification115-tsv-duplicate-row: duplicate/drop evidence must be rejected."""
import ast
import re
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'tools/re008_heartbeat_classification115.py'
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
        mod.EXPECTED_CASES = 2
        head = 'found\tnumerator_bits\tdenominator_bits\tthreshold_bits\tflag\tage_bits\tresult\tpayload'
        r1 = '0\t4607182418800017408\t4607182418800017408\t4602678819172646912\t0\t4651998512748167168\tmissing\t0'
        r2 = '1\t0\t0\t4602678819172646912\t0\t4640537203540230144\tskip\t3'
        self.assertEqual(mod.verify_cases(head + '\n' + r1 + '\n' + r2 + '\n'), 2)
        with self.assertRaises(ValueError):
            mod.verify_cases(head + '\n' + r1 + '\n' + r1 + '\n')
        with self.assertRaises(ValueError):
            mod.verify_cases(head + '\n' + r1 + '\textra\n' + r2 + '\n')
if __name__ == "__main__":
    unittest.main()
