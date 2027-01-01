import ast, os, tempfile, unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-014-node115-field-adapter-drift-review-20261031/originals/tests/test_node115_field_adapter_drift.py'
class SortedIterdirTest(unittest.TestCase):
    def test_no_bare_iterdir_drives_iteration(self):
        tree = ast.parse(TARGET.read_text(encoding="utf-8"))
        parent = {}
        for node in ast.walk(tree):
            for child in ast.iter_child_nodes(node):
                parent[child] = node
        wrapped = 0
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
               and node.func.attr == "iterdir":
                par = parent.get(node)
                if isinstance(par, (ast.For, ast.comprehension)):
                    shielded = False
                    anc = node
                    while anc in parent:
                        anc = parent[anc]
                        if isinstance(anc, ast.Call) and isinstance(anc.func, ast.Name) \
                           and anc.func.id in ("sorted", "set", "frozenset", "len", "min", "max", "any", "all"):
                            shielded = True
                            break
                        if isinstance(anc, (ast.For, ast.Assign, ast.Return, ast.Expr, ast.If, ast.While)):
                            break
                    self.assertTrue(shielded,
                        "Path.iterdir order is arbitrary; iteration must be sorted")
                if isinstance(par, ast.Call) and isinstance(par.func, ast.Name) and par.func.id == "sorted":
                    wrapped += 1
        self.assertGreaterEqual(wrapped, 2)
    def test_sorted_listing_is_deterministic_positive_control(self):
        with tempfile.TemporaryDirectory() as td:
            for name in ("b.txt", "a.txt", "c.txt"):
                Path(td, name).write_text(name, encoding="utf-8")
            self.assertEqual([p.name for p in sorted(Path(td).iterdir())], ["a.txt", "b.txt", "c.txt"])
            self.assertEqual({p.name for p in Path(td).iterdir()}, {"a.txt", "b.txt", "c.txt"})
if __name__ == "__main__":
    unittest.main()
