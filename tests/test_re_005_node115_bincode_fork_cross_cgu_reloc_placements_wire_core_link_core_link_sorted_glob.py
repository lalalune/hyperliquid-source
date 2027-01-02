import ast, tempfile, unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-node115-bincode-fork-cross-cgu-reloc-placements/wire-core-link/core_link.py'
class SortedGlobTest(unittest.TestCase):
    def test_no_bare_glob_drives_iteration(self):
        tree = ast.parse(TARGET.read_text(encoding="utf-8"))
        parent = {}
        for node in ast.walk(tree):
            for child in ast.iter_child_nodes(node):
                parent[child] = node
        wrapped = 0
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
               and node.func.attr in ("glob", "rglob", "iglob"):
                par = parent.get(node)
                if isinstance(par, (ast.For, ast.comprehension)):
                    self.fail("glob/rglob order is arbitrary; iteration must be sorted")
                if isinstance(par, ast.Call) and isinstance(par.func, ast.Name) and par.func.id == "sorted":
                    wrapped += 1
        self.assertGreaterEqual(wrapped, 2)
    def test_sorted_glob_is_deterministic_positive_control(self):
        with tempfile.TemporaryDirectory() as td:
            for name in ("b.txt", "a.txt", "c.txt"):
                Path(td, name).write_text(name, encoding="utf-8")
            self.assertEqual([p.name for p in sorted(Path(td).glob("*.txt"))], ["a.txt", "b.txt", "c.txt"])
            self.assertEqual({p.name for p in Path(td).rglob("*.txt")}, {"a.txt", "b.txt", "c.txt"})
if __name__ == "__main__":
    unittest.main()
