"""re010-action-msgpack-number-identifier-115-duplicate-section-name: duplicate section name must be rejected."""
import ast
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'tools/re010_action_msgpack_number_identifier_115.py'
def _extract(name):
    src = TARGET.read_text(encoding='utf-8')
    tree = ast.parse(src)
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name)
    ns = {}
    exec(compile(ast.Module(body=[fn], type_ignores=[]), '<fn>', 'exec'), ns)
    return ns[name]
ROWS = [{'name': '.text', 'offset': 0x100}, {'name': '.rodata', 'offset': 0x200}]
DUP = ROWS + [{'name': '.text', 'offset': 0x300}]
class DuplicateSectionTests(unittest.TestCase):
    def test_map_single_ok(self):
        fn = _extract('_sections_by_name_219_0004')
        self.assertEqual(fn(ROWS)['.text']['offset'], 0x100)
    def test_map_duplicate_rejected(self):
        fn = _extract('_sections_by_name_219_0004')
        with self.assertRaises(ValueError):
            fn(DUP)
if __name__ == '__main__':
    unittest.main()
