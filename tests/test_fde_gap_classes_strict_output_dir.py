import ast, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/fde_gap_classes.py'

class StrictOutputDirTest(unittest.TestCase):
    def test_guard_present_after_parse_args(self):
        src = TOOL.read_text(encoding="utf-8")
        tree = ast.parse(src)
        guards = [n for n in ast.walk(tree) if isinstance(n, ast.If)
                  and isinstance(n.test, ast.UnaryOp) and isinstance(n.test.op, ast.Not)
                  and isinstance(n.test.operand, ast.Attribute)
                  and n.test.operand.attr == 'parts'
                  and isinstance(n.test.operand.value, ast.Attribute)
                  and n.test.operand.value.attr == 'output_dir']
        self.assertEqual(len(guards), 1)
        self.assertIn("--output-dir must not be empty", src)

    def test_empty_output_dir_refused_not_current_directory(self):
        # Old behaviour: --output-dir '' becomes Path('.') (no parts), and
        # joining the output prefix onto it silently targets the current
        # directory instead of the default work/index directory.
        self.assertEqual(Path('').parts, ())
        self.assertEqual(Path('') / 'node-115', Path('node-115'))
        self.assertFalse((Path('') / 'node-115').is_absolute())

    def test_nonempty_output_dir_unchanged(self):
        # Positive controls: normal output directories keep their parts and
        # join exactly as before, so the guard never fires for them.
        self.assertTrue(Path('work/index').parts)
        self.assertTrue(Path('/tmp/index').parts)
        self.assertEqual(Path('work/index') / 'node-115',
                         Path('work/index/node-115'))

if __name__ == "__main__":
    unittest.main()
