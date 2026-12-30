"""orphan-queue-writer-static-fde-table-duplicate: duplicate/drop evidence must be rejected."""
import ast
import re
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'tools/orphan_queue_writer_static.py'
def _extract(name, extra=None):
    src = TARGET.read_text(encoding='utf-8')
    tree = ast.parse(src)
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name)
    ns = {'re': re}
    ns.update(extra or {})
    exec(compile(ast.Module(body=[fn], type_ignores=[]), '<fn>', 'exec'), ns)
    return ns[name]
class _Result:
    def __init__(self, stdout):
        self.stdout = stdout
class _FakeSubprocess:
    text = ''
    @staticmethod
    def run(args, capture_output=True, text=True):
        return _Result(_FakeSubprocess.text)
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        fn = _extract('fde_table', {'subprocess': _FakeSubprocess, 'TARGET': 'snap'})
        _FakeSubprocess.text = 'x FDE cie=0 pc=0000000000001000..0000000000002000\n'
        self.assertEqual(fn(), [(0x1000, 0x2000)])
        _FakeSubprocess.text = ('x FDE cie=0 pc=0000000000001000..0000000000002000\n'
                                'y FDE cie=0 pc=0000000000001000..0000000000003000\n')
        with self.assertRaises(ValueError):
            fn()
if __name__ == "__main__":
    unittest.main()
