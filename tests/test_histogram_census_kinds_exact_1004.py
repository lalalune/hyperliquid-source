"""Regression test (RE-001-histogram-stats-family-115)."""
import ast, copy
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-histogram-stats-family-115/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_CENSUS_KINDS', 'census_shape_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert census_shape_mismatch({k: {kind: 0 for kind in v} for k, v in EXPECTED_CENSUS_KINDS.items()}) is None
bad={k: {kind: 0 for kind in v} for k, v in EXPECTED_CENSUS_KINDS.items()}; del bad['0x606b080']['calls']; assert census_shape_mismatch(bad) is not None
bad={k: {kind: 0 for kind in v} for k, v in EXPECTED_CENSUS_KINDS.items()}; del bad['0x6070810']; assert census_shape_mismatch(bad) is not None
print("exactness checks pass")
