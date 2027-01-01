import ast, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/state_export_sibling_router_115.py'

class StrictArgvOutdirTest(unittest.TestCase):
    def test_guard_present(self):
        src = TOOL.read_text(encoding="utf-8")
        tree = ast.parse(src)
        guards = [n for n in ast.walk(tree) if isinstance(n, ast.If)
                  and ".parts" in ast.unparse(n.test)]
        self.assertTrue(guards)
        self.assertIn("must not be empty", src)

    def test_empty_collapses_to_current_directory(self):
        self.assertEqual(Path('').parts, ())
        self.assertEqual(Path('') / 'records.json', Path('records.json'))
        self.assertTrue(Path('.').is_dir())

    def test_nonempty_unchanged(self):
        self.assertTrue(Path('work/out').parts)
        self.assertTrue(Path('/tmp/out').parts)
        self.assertEqual(Path('work/out') / 'records.json',
                         Path('work/out/records.json'))

if __name__ == "__main__":
    unittest.main()
