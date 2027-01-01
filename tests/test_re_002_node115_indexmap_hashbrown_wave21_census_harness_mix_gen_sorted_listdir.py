import ast, os, tempfile, unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-indexmap-hashbrown-wave21-census/harness/mix/gen.py'
class SortedListdirTest(unittest.TestCase):
    def test_no_bare_listdir_drives_iteration(self):
        tree = ast.parse(TARGET.read_text(encoding="utf-8"))
        parent = {}
        for node in ast.walk(tree):
            for child in ast.iter_child_nodes(node):
                parent[child] = node
        wrapped = 0
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
               and node.func.attr == "listdir" and isinstance(node.func.value, ast.Name) \
               and node.func.value.id == "os":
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
                        "os.listdir order is arbitrary; iteration must be sorted")
                if isinstance(par, ast.Call) and isinstance(par.func, ast.Name) and par.func.id == "sorted":
                    wrapped += 1
        self.assertGreaterEqual(wrapped, 1)
    def test_sorted_listing_is_deterministic_positive_control(self):
        with tempfile.TemporaryDirectory() as td:
            for name in ("b.txt", "a.txt", "c.txt"):
                Path(td, name).write_text(name, encoding="utf-8")
            self.assertEqual(sorted(os.listdir(td)), ["a.txt", "b.txt", "c.txt"])
            self.assertEqual(set(os.listdir(td)), {"a.txt", "b.txt", "c.txt"})
if __name__ == "__main__":
    unittest.main()
