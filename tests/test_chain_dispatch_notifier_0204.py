"""Regression test (research/work-items/RE-001-chain-dispatch-notifier-1bca30-115)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-chain-dispatch-notifier-1bca30-115/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_CENSUS_PY_EXACT', 'census_py_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert census_py_exact_mismatch(EXPECTED_CENSUS_PY_EXACT) is None
assert census_py_exact_mismatch(EXPECTED_CENSUS_PY_EXACT+['tampered'])=='census.py'
assert census_py_exact_mismatch([])=='census.py'
print("exactness checks pass")
