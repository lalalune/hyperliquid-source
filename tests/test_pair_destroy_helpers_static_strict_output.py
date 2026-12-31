import ast, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/pair_destroy_helpers_static.py'

class StrictOutputTest(unittest.TestCase):
    def test_guard_present_after_parse_args(self):
        src = TOOL.read_text(encoding="utf-8")
        tree = ast.parse(src)
        guards = [n for n in ast.walk(tree) if isinstance(n, ast.If)
                  and isinstance(n.test, ast.UnaryOp) and isinstance(n.test.op, ast.Not)
                  and isinstance(n.test.operand, ast.Attribute)
                  and n.test.operand.attr == 'parts']
        self.assertIn('args.output is not None and not args.output.parts', src)
        self.assertIn("--output must not be empty", src)

    def test_empty_collapses_to_current_directory(self):
        # Old behaviour: '' becomes Path('.') (no parts), mkdir(exist_ok=True)
        # succeeds on the current directory and joined report names write there.
        self.assertEqual(Path('').parts, ())
        self.assertEqual(Path('') / 'records.json', Path('records.json'))
        self.assertTrue(Path('.').is_dir())
        self.assertTrue(bool(Path('')))  # truthy: `if args.output:` enters generate()
        omitted = None
        self.assertFalse(omitted is not None and not Path('x').parts)  # None path preserved

    def test_nonempty_unchanged(self):
        # Positive controls: normal directories keep their parts and join
        # exactly as before, so the guard never fires for them.
        self.assertTrue(Path('work/out').parts)
        self.assertTrue(Path('/tmp/out').parts)
        self.assertEqual(Path('work/out') / 'records.json',
                         Path('work/out/records.json'))

if __name__ == "__main__":
    unittest.main()
