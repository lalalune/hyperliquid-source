import ast, os, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/node115_lu_opt_hpa_leaves_bin_tails.py'

def load_helper():
    src = TOOL.read_text(encoding="utf-8")
    for node in ast.parse(src).body:
        if isinstance(node, ast.FunctionDef) and node.name == "_strict_manifest_path":
            ns = {"os": os}
            exec(ast.get_source_segment(src, node), ns)
            return ns["_strict_manifest_path"]
    raise AssertionError("helper missing")

BASE = "/repo/research/work-items/RE-001-packet"

class StrictManifestPathTest(unittest.TestCase):
    def test_no_bare_normpath_join_outside_helper(self):
        bad = []
        for node in ast.parse(TOOL.read_text(encoding="utf-8")).body:
            if isinstance(node, ast.FunctionDef) and node.name == "_strict_manifest_path":
                continue
            for n in ast.walk(node):
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "normpath":
                    bad.append(n.lineno)
        self.assertEqual(bad, [])

    def test_escape_silent_without_helper(self):
        self.assertEqual(os.path.normpath(os.path.join(BASE, "/etc/passwd")), "/etc/passwd")
        self.assertEqual(os.path.normpath(os.path.join(BASE, "../../../../etc/passwd")), "/etc/passwd")

    def test_absolute_and_escape_raise_with_helper(self):
        resolve = load_helper()
        with self.assertRaises(ValueError):
            resolve(BASE, "/etc/passwd")
        with self.assertRaises(ValueError):
            resolve(BASE, "../../../../etc/passwd")

    def test_packet_and_repo_entries_unchanged(self):
        resolve = load_helper()
        self.assertEqual(resolve(BASE, "records.json"),
                         os.path.normpath(os.path.join(BASE, "records.json")))
        self.assertEqual(resolve(BASE, "../../../tools/x.py"), "/repo/tools/x.py")
        self.assertEqual(resolve(BASE, "../../../tests/test_x.py"), "/repo/tests/test_x.py")

if __name__ == "__main__":
    unittest.main()
