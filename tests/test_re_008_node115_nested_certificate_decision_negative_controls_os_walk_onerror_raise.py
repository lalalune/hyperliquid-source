import ast, os, tempfile, unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-node115-nested-certificate-decision/negative_controls.py'
def _raise_walk_error(error):
    raise error
class OsWalkOnerrorRaiseTest(unittest.TestCase):
    def test_every_os_walk_raises_on_error(self):
        tree = ast.parse(TARGET.read_text(encoding="utf-8"))
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
                 and isinstance(n.func, ast.Attribute) and n.func.attr == "walk"
                 and isinstance(n.func.value, ast.Name) and n.func.value.id == "os"]
        self.assertTrue(calls)
        for call in calls:
            kw = {k.arg: k.value for k in call.keywords}
            self.assertIn("onerror", kw)
            self.assertEqual(kw["onerror"].id, "_raise_walk_error")
        helpers = [n for n in tree.body if isinstance(n, ast.FunctionDef)
                   and n.name == "_raise_walk_error"]
        self.assertEqual(len(helpers), 1)
    def test_unreadable_root_is_refused_not_silently_empty(self):
        missing = "/nonexistent-walk-root-for-test"
        self.assertEqual(list(os.walk(missing)), [])
        with self.assertRaises(OSError):
            list(os.walk(missing, onerror=_raise_walk_error))
    def test_canonical_walk_positive_control(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td); (root / "sub").mkdir()
            (root / "a.txt").write_text("a"); (root / "sub" / "b.txt").write_text("b")
            seen = sorted(f for _, _, files in os.walk(root, onerror=_raise_walk_error) for f in files)
            self.assertEqual(seen, ["a.txt", "b.txt"])
if __name__ == "__main__":
    unittest.main()
