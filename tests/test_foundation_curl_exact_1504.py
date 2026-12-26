"""Regression test (research/work-items/RE-001-node115-foundation-curl)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-node115-foundation-curl/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_BACKEND_RS_EXACT', 'backend_rs_exact_mismatch', 'EXPECTED_BASE_RS_EXACT', 'base_rs_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert backend_rs_exact_mismatch(EXPECTED_BACKEND_RS_EXACT) is None
assert backend_rs_exact_mismatch(EXPECTED_BACKEND_RS_EXACT+['tampered'])=='backend.rs'
assert backend_rs_exact_mismatch([])=='backend.rs'
assert base_rs_exact_mismatch(EXPECTED_BASE_RS_EXACT) is None
assert base_rs_exact_mismatch(EXPECTED_BASE_RS_EXACT+['tampered'])=='base.rs'
assert base_rs_exact_mismatch([])=='base.rs'
print("exactness checks pass")
