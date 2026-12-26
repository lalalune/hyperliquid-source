"""Regression test (research/work-items/RE-001-node115-foundation-lock-vec-scope)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-node115-foundation-lock-vec-scope/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_SCOPE_4F18BD0_RS_EXACT', 'scope_4f18bd0_rs_exact_mismatch', 'EXPECTED_SCOPE_RS_EXACT', 'scope_rs_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert scope_4f18bd0_rs_exact_mismatch(EXPECTED_SCOPE_4F18BD0_RS_EXACT) is None
assert scope_4f18bd0_rs_exact_mismatch(EXPECTED_SCOPE_4F18BD0_RS_EXACT+['tampered'])=='scope-4f18bd0.rs'
assert scope_4f18bd0_rs_exact_mismatch([])=='scope-4f18bd0.rs'
assert scope_rs_exact_mismatch(EXPECTED_SCOPE_RS_EXACT) is None
assert scope_rs_exact_mismatch(EXPECTED_SCOPE_RS_EXACT+['tampered'])=='scope.rs'
assert scope_rs_exact_mismatch([])=='scope.rs'
print("exactness checks pass")
