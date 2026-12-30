"""chain-origin-writers-static-frames-fde-duplicate: duplicate/drop evidence must be rejected."""
import ast
import re
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'tools/chain_origin_writers_static.py'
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
        fn = _extract('_exact_fde_line_217_2304')
        line = '0072b2e8 0000000000000050 00394bc0 FDE cie=0039672c pc=0000000000001000..0000000000002000'
        self.assertEqual(fn([line], 0x1000, 0x2000), line)
        with self.assertRaises(ValueError):
            fn([line, line], 0x1000, 0x2000)
        with self.assertRaises(ValueError):
            fn([], 0x1000, 0x2000)
if __name__ == "__main__":
    unittest.main()
