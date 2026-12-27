"""Guard for the path-append-shadow fix in tools/test_re015_spot_mark_codec_115_lea_register_ud.py.

sys.path.append(tools_dir) puts the tools directory after cwd,
PYTHONPATH and site-packages, so a same-named module earlier on
sys.path silently shadows the module under test. insert(0, ...) puts
the tools directory first, matching the other tools/test_*.py files.
"""
import ast, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "test_re015_spot_mark_codec_115_lea_register_ud.py"

class Guard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = TOOL.read_text(encoding="utf-8")
        cls.tree = ast.parse(cls.source)

    def test_no_sys_path_append(self):
        self.assertNotIn("sys.path.append", self.source)
    def test_insert_at_front_present(self):
        self.assertIn("sys.path.insert(0,", self.source)
    def test_append_can_be_shadowed_insert_cannot(self):
        # Positive control: with append, an earlier entry wins; with
        # insert(0), the tools directory wins.
        import importlib.machinery, tempfile
        with tempfile.TemporaryDirectory() as td:
            a, b = Path(td) / "a", Path(td) / "b"
            a.mkdir(); b.mkdir()
            (a / "shadow_probe_mod.py").write_text("WHERE = 'a'\n", encoding="utf-8")
            (b / "shadow_probe_mod.py").write_text("WHERE = 'b'\n", encoding="utf-8")
            path = [str(a)]
            path.append(str(b))  # the old pattern
            spec = importlib.machinery.PathFinder.find_spec("shadow_probe_mod", path)
            self.assertEqual(Path(spec.origin).parent, a)
            path = [str(a)]
            path.insert(0, str(b))  # the fixed pattern
            spec = importlib.machinery.PathFinder.find_spec("shadow_probe_mod", path)
            self.assertEqual(Path(spec.origin).parent, b)

if __name__ == "__main__":
    unittest.main()
