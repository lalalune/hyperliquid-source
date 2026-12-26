"""Regression test (RE-001-distinct-key-sum-115)."""
import ast
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-distinct-key-sum-115/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_FRAME_ROWS', 'frames_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want
                     for t in getattr(n, 'targets', [])))]
ns = {}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
EXPECTED_FRAME_ROWS = ns['EXPECTED_FRAME_ROWS']
frames_mismatch = ns['frames_mismatch']

good = "\n".join(['0034e3e0 0000000000000010 0034e3e4 FDE cie=00000000 pc=0000000005dd3570..0000000005dd357d', '0074a4a8 0000000000000050 0001a27c FDE cie=00730230 pc=0000000005f90da0..0000000005f90fe2']) + "\n"
class Exactness(unittest.TestCase):
    def test_rows_bound(self):
        self.assertIsNone(frames_mismatch(good))
        lines = good.splitlines()
        a, b = lines[0].split(" "), lines[1].split(" ")
        a[0], b[0] = b[0], a[0]; a[1], b[1] = b[1], a[1]
        swapped = " ".join(a) + "\n" + " ".join(b) + "\n"
        self.assertEqual(frames_mismatch(swapped), "frames.txt")
        self.assertEqual(frames_mismatch(good + lines[0] + "\n"), "frames.txt")

if __name__ == '__main__':
    unittest.main()
