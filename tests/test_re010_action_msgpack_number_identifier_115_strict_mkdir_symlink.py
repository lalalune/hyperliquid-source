import ast
import tempfile
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / 'tools/re010_action_msgpack_number_identifier_115.py'


def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    nodes = [n for n in tree.body
             if isinstance(n, ast.FunctionDef) and n.name == "_strict_mkdir"]
    assert len(nodes) == 1, "helper missing"
    ns = {}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), "<helper>", "exec"), ns)
    return ns["_strict_mkdir"]


strict_mkdir = load_helper()


class StrictMkdirSymlinkTest(unittest.TestCase):
    def test_no_bare_site_remains(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        bare = strict_calls = 0
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and node.func.attr == "mkdir" \
                    and any(k.arg == "exist_ok" for k in node.keywords):
                bare += 1
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                    and node.func.id == "_strict_mkdir":
                strict_calls += 1
        self.assertEqual(bare, 1)  # only inside the helper itself
        self.assertGreaterEqual(strict_calls, 1)

    def test_symlinked_output_dir_refused(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real = root / "real"
            real.mkdir()
            link = root / "out"
            link.symlink_to(real, target_is_directory=True)
            # Defect shown: plain mkdir(exist_ok=True) silently accepts
            # the link, so writes under out/ land in real/.
            link.mkdir(parents=True, exist_ok=True)
            with self.assertRaises(FileExistsError):
                strict_mkdir(link, parents=True)
            dangling = root / "dangling"
            dangling.symlink_to(root / "missing", target_is_directory=True)
            with self.assertRaises(FileExistsError):
                strict_mkdir(dangling, parents=True)

    def test_normal_directories_unchanged_positive_control(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            nested = root / "a" / "b" / "out"
            self.assertEqual(strict_mkdir(nested, parents=True), nested)
            self.assertTrue(nested.is_dir())
            # Legitimate rerun: pre-existing real directory accepted.
            self.assertEqual(strict_mkdir(nested, parents=True), nested)
            plain = root / "plain"
            strict_mkdir(plain)
            self.assertTrue(plain.is_dir())
            a_file = root / "file"
            a_file.write_text("x", encoding="utf-8")
            with self.assertRaises(FileExistsError):
                strict_mkdir(a_file, parents=True)


if __name__ == "__main__":
    unittest.main()
