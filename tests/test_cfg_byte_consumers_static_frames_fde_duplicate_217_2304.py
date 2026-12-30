"""cfg-byte-consumers-static-frames-fde-duplicate: duplicate/drop evidence must be rejected."""
import ast
import re
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'tools/cfg_byte_consumers_static.py'
def _extract(name, extra=None):
    src = TARGET.read_text(encoding='utf-8')
    tree = ast.parse(src)
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name)
    ns = {'re': re}
    ns.update(extra or {})
    exec(compile(ast.Module(body=[fn], type_ignores=[]), '<fn>', 'exec'), ns)
    return ns[name]
class _FakeSubprocess:
    text = ''
    @staticmethod
    def check_output(args, text=True):
        return _FakeSubprocess.text
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        fn = _extract('frames_for', {'subprocess': _FakeSubprocess, 'BODIES': {'body': (0x1000, 0x2000)}})
        line = '0072b2e8 0000000000000050 00394bc0 FDE cie=0039672c pc=0000000000001000..0000000000002000'
        _FakeSubprocess.text = line + '\n'
        self.assertEqual(fn('snap'), [line])
        _FakeSubprocess.text = line + '\n' + line + '\n'
        with self.assertRaises(ValueError):
            fn('snap')
        _FakeSubprocess.text = line.replace('..0000000000002000', '..0000000000003000') + '\n'
        with self.assertRaises(ValueError):
            fn('snap')
if __name__ == "__main__":
    unittest.main()
