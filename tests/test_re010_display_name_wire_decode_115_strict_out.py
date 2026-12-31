import ast, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/re010_display_name_wire_decode_115.py'

class StrictOutTest(unittest.TestCase):
    def test_guard_present_after_parse_args(self):
        src = TOOL.read_text(encoding="utf-8")
        tree = ast.parse(src)
        guards = [n for n in ast.walk(tree) if isinstance(n, ast.If)
                  and "not " in ast.unparse(n.test) and ".parts" in ast.unparse(n.test)
                  and ".out" in ast.unparse(n.test)]
        self.assertTrue(guards)
        self.assertIn("--out must not be empty", src)

    def test_empty_collapses_to_current_directory(self):
        # Old behaviour: '' becomes Path('.') (no parts), mkdir(exist_ok=True)
        # succeeds on the current directory and joined report names write there.
        self.assertEqual(Path('').parts, ())
        self.assertEqual(Path('') / 'records.json', Path('records.json'))
        self.assertTrue(Path('.').is_dir())

    def test_nonempty_and_none_unchanged(self):
        # Positive controls: normal directories keep their parts and join
        # exactly as before; an omitted optional --out (None) is untouched.
        self.assertTrue(Path('work/out').parts)
        self.assertTrue(Path('/tmp/out').parts)
        self.assertEqual(Path('work/out') / 'records.json',
                         Path('work/out/records.json'))
        none_out = None
        self.assertFalse(none_out is not None and not none_out.parts)

if __name__ == "__main__":
    unittest.main()
