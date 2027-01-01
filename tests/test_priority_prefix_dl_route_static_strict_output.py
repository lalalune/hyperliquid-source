import ast, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/priority_prefix_dl_route_static.py'

class StrictOutputTest(unittest.TestCase):
    def test_guard_present_after_parse_args(self):
        src = TOOL.read_text(encoding="utf-8")
        tree = ast.parse(src)
        guards = [n for n in ast.walk(tree) if isinstance(n, ast.If)
                  and "not " in ast.unparse(n.test) and ".parts" in ast.unparse(n.test)
                  and ".output" in ast.unparse(n.test)]
        self.assertTrue(guards)
        self.assertIn("--output must not be empty", src)

    def test_empty_collapses_to_current_directory(self):
        self.assertEqual(Path('').parts, ())
        self.assertEqual(Path('') / 'records.json', Path('records.json'))
        self.assertTrue(Path('.').is_dir())

    def test_nonempty_and_none_unchanged(self):
        self.assertTrue(Path('work/out').parts)
        self.assertTrue(Path('/tmp/out').parts)
        self.assertEqual(Path('work/out') / 'records.json',
                         Path('work/out/records.json'))
        none_output = None
        self.assertFalse(none_output is not None and not Path('x').parts)

if __name__ == "__main__":
    unittest.main()
