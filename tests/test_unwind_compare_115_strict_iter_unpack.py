import ast, struct, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/unwind_compare_115.py'
def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == '_iter_unpack_strict':
            ns = {"struct": struct}
            exec(compile(ast.Module(body=[node], type_ignores=[]), str(TOOL), "exec"), ns)
            return ns['_iter_unpack_strict']
    raise AssertionError('_iter_unpack_strict helper not found')
class StrictIterUnpackTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.check = staticmethod(load_helper())
    def test_no_bare_section_slice_remains(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        spans = [(f.lineno, f.end_lineno) for f in tree.body
                 if isinstance(f, ast.FunctionDef) and f.name == '_iter_unpack_strict']
        bad = [n.lineno for n in ast.walk(tree)
               if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
               and n.func.attr == 'iter_unpack' and len(n.args) == 2
               and not any(a <= n.lineno <= b for a, b in spans)
               and isinstance(n.args[1], ast.Subscript) and isinstance(n.args[1].slice, ast.Slice)]
        self.assertEqual(bad, [])
    def test_intact_section_delegates_identically(self):
        entries = [(0x1000, 8, -16), (0x2000, 8, 32)]
        blob = b"".join(struct.pack('<QQq', *e) for e in entries)
        data = b"PAD!" + blob
        self.assertEqual(list(self.check('<QQq', data, 4, len(blob))), entries)
        self.assertEqual(list(self.check('<QQq', data, 4, len(blob))),
                         list(struct.iter_unpack('<QQq', blob)))
    def test_truncated_by_one_entry_refused_not_silent(self):
        entries = [(0x1000, 8, -16), (0x2000, 8, 32)]
        blob = b"".join(struct.pack('<QQq', *e) for e in entries)
        truncated = blob[:24]
        self.assertEqual(list(struct.iter_unpack('<QQq', truncated)), entries[:1])
        with self.assertRaises(ValueError):
            list(self.check('<QQq', truncated, 0, len(blob)))
    def test_empty_slice_refused(self):
        self.assertEqual(list(struct.iter_unpack('<QQq', b'')), [])
        with self.assertRaises(ValueError):
            list(self.check('<QQq', b'', 0, 24))
if __name__ == "__main__": unittest.main()
