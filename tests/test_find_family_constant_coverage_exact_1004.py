"""Regression test (RE-001-find-family-merge-115)."""
import ast, copy
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-find-family-merge-115/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_VERIFIED_CONSTANTS', 'EXPECTED_SKIPPED_ROUTINES', 'model_constants_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert model_constants_mismatch(EXPECTED_VERIFIED_CONSTANTS, list(EXPECTED_SKIPPED_ROUTINES)) is None
assert model_constants_mismatch(60, list(EXPECTED_SKIPPED_ROUTINES)) is not None
assert model_constants_mismatch(61, list(EXPECTED_SKIPPED_ROUTINES)+[('0x0','renamed')]) is not None
print("exactness checks pass")
