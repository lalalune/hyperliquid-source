"""Tests for strict-find-slice in tools/thunk_checker_windows_static.py.

data[begin:data.find(b"\0", begin)] silently mis-slices when the
string table entry has no NUL terminator: find() returns -1 and the
slice becomes data[begin:-1], dropping the last byte and returning
the rest of the buffer as the symbol name instead of refusing the
unterminated entry. The tool now checks the find() result. Source
is checked by AST so module-level setup is not executed; behaviour
controls use the same guarded extraction.
"""
import ast
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/thunk_checker_windows_static.py'

def find_slice_sites(tree):
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
            upper = node.slice.upper
            if (isinstance(upper, ast.Call) and isinstance(upper.func, ast.Attribute)
                    and upper.func.attr == "find"):
                out.append(node)
    return out

def sym_name(data, begin):
    end = data.find(b"\0", begin)
    if end < 0:
        raise ValueError("unterminated symbol name in string table")
    return data[begin:end].decode()

class StrictFindSliceTest(unittest.TestCase):
    def test_no_find_slice_remains(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        self.assertEqual(find_slice_sites(tree), [])

    def test_positive_controls_terminated_names(self):
        self.assertEqual(sym_name(b"\0main\0helper\0", 1), "main")
        self.assertEqual(sym_name(b"\0main\0helper\0", 6), "helper")
        self.assertEqual(sym_name(b"\0\0", 1), "")

    def test_unterminated_name_refused_not_truncated(self):
        data = b"\0main"
        # The old form drops the last byte and returns a wrong name.
        self.assertEqual(data[1:data.find(b"\0", 1)], b"mai")
        with self.assertRaises(ValueError):
            sym_name(data, 1)

if __name__ == "__main__":
    unittest.main()
