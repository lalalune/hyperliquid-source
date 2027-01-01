import ast, csv, io, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/action_wire_variant_dispatch_crosswalk_115.py'

def load_helper():
    src = TOOL.read_text(encoding="utf-8")
    tree = ast.parse(src)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_strict_dict_rows":
            ns = {"csv": csv}
            exec(ast.get_source_segment(src, node), ns)
            return ns["_strict_dict_rows"]
    raise AssertionError("helper missing")

class StrictDictRowsTest(unittest.TestCase):
    def test_no_plain_list_dictreader(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        bad = []
        for n in ast.walk(tree):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "list" and n.args:
                inner = n.args[0]
                if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Attribute) and inner.func.attr == "DictReader":
                    bad.append(n)
        self.assertEqual(bad, [])

    def test_malformed_silent_without_helper(self):
        rows = list(csv.DictReader(io.StringIO("a\tb\n1\t2\t3\n"), delimiter="\t"))
        self.assertEqual(rows[0][None], ["3"])
        rows = list(csv.DictReader(io.StringIO("a\tb\n1\n"), delimiter="\t"))
        self.assertIsNone(rows[0]["b"])

    def test_malformed_raises_with_helper(self):
        read = load_helper()
        for bad in ("a\tb\n1\t2\t3\n", "a\tb\n1\n", "a\ta\n1\t2\n", ""):
            with self.assertRaises(ValueError):
                read(io.StringIO(bad), delimiter="\t")

    def test_normal_unchanged(self):
        read = load_helper()
        rows = read(io.StringIO("a\tb\n1\t2\n3\t4\n"), delimiter="\t")
        self.assertEqual(rows, [{"a": "1", "b": "2"}, {"a": "3", "b": "4"}])

if __name__ == "__main__":
    unittest.main()
