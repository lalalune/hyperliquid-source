"""Regression test (RE-001-chunked-array-teardown-58fb0-115)."""
import ast
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-chunked-array-teardown-58fb0-115/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['DIGEST', 'provenance_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want
                     for t in getattr(n, 'targets', [])))]
ns = {}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
DIGEST = ns['DIGEST']
provenance_mismatch = ns['provenance_mismatch']

class Exactness(unittest.TestCase):
    def test_path_bound(self):
        good = [{"path": "artifacts/node/115/hl-node", "sha256": DIGEST}]
        self.assertIsNone(provenance_mismatch(good))
        bad = [{"path": "artifacts/node/115/hl-node", "sha256": "0" * 64},
               {"path": "artifacts/other", "sha256": DIGEST}]
        self.assertEqual(provenance_mismatch(bad), "provenance/artifacts.json")
        self.assertEqual(provenance_mismatch(good + good),
                         "provenance/artifacts.json")

if __name__ == '__main__':
    unittest.main()
