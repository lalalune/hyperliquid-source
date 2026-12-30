"""dispatcher-sign-exit-static-readelf-frames-duplicate-range: duplicate/drop evidence must be rejected."""
import ast
import re
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'tools/dispatcher_sign_exit_static.py'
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
        fn = _extract('readelf_frames', {'subprocess': _FakeSubprocess})
        line = '00001000 00000020 00000000 FDE cie=00000000 pc=1000..2000'
        _FakeSubprocess.text = line + '\n'
        ranges, lines = fn('snap')
        self.assertEqual(ranges, [(0x1000, 0x2000)])
        _FakeSubprocess.text = line + '\n' + line.replace('00001000', '00002000') + '\n'
        with self.assertRaises(ValueError):
            fn('snap')
        _FakeSubprocess.text = '00001000 00000020 00000000 FDE cie=00000000 pc=2000..2000\n'
        with self.assertRaises(ValueError):
            fn('snap')
if __name__ == "__main__":
    unittest.main()
