"""hl-quantities-deploy-dispatch-115-relocation-duplicate-slot: duplicate relocation slot must be rejected."""
import ast
import struct
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'tools/hl_quantities_deploy_dispatch_115.py'
def _extract(name, extra=None):
    src = TARGET.read_text(encoding='utf-8')
    tree = ast.parse(src)
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name)
    ns = {'struct': struct}
    ns.update(extra or {})
    exec(compile(ast.Module(body=[fn], type_ignores=[]), '<fn>', 'exec'), ns)
    return ns[name]
class DuplicateRelocationTests(unittest.TestCase):
    def test_single_slot_ok(self):
        fn = _extract('_relative_map_218_2334')
        self.assertEqual(fn([(0x1000, 8, 0x2000, 0)]), {0x1000: 0x2000})
    def test_duplicate_slot_rejected(self):
        fn = _extract('_relative_map_218_2334')
        with self.assertRaises(ValueError):
            fn([(0x1000, 8, 0x2000, 0), (0x1000, 8, 0x3000, 0)])
if __name__ == '__main__':
    unittest.main()
