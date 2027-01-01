import ast, os, tempfile, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/node115_lu_giveback_drivers.py'

def _onerror():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    nodes = [n for n in tree.body if isinstance(n, ast.FunctionDef)
             and n.name == "_strict_walk_onerror"]
    assert nodes, "strict walk onerror helper missing"
    ns = {}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(TOOL), "exec"), ns)
    return ns["_strict_walk_onerror"]

class StrictOsWalkOnerrorTest(unittest.TestCase):
    def test_all_walk_calls_have_onerror(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        walks = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
                 and isinstance(n.func, ast.Attribute) and n.func.attr == "walk"
                 and isinstance(n.func.value, ast.Name)
                 and n.func.value.id == "os"]
        self.assertTrue(walks)
        for node in walks:
            self.assertTrue(any(k.arg == "onerror" for k in node.keywords))

    def test_missing_dir_silent_without_onerror(self):
        self.assertEqual(list(os.walk("/nonexistent-strict-walk-dir")), [])

    def test_missing_dir_raises_with_onerror(self):
        with self.assertRaises(OSError):
            list(os.walk("/nonexistent-strict-walk-dir", onerror=_onerror()))

    def test_existing_dir_unchanged(self):
        with tempfile.TemporaryDirectory() as td:
            Path(td, "a.o").write_text("x")
            found = [f for _, _, files in os.walk(td, onerror=_onerror())
                     for f in files]
            self.assertEqual(found, ["a.o"])

if __name__ == "__main__":
    unittest.main()
