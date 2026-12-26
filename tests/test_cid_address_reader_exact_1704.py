"""Regression test (research/work-items/RE-001-node115-cid-address-reader)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-node115-cid-address-reader/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_DIFFERENTIAL_LOG_EXACT', 'differential_log_exact_mismatch', 'EXPECTED_COMPARE_RS_EXACT', 'compare_rs_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert differential_log_exact_mismatch(EXPECTED_DIFFERENTIAL_LOG_EXACT) is None
assert differential_log_exact_mismatch(EXPECTED_DIFFERENTIAL_LOG_EXACT+['tampered'])=='differential.log'
assert differential_log_exact_mismatch([])=='differential.log'
assert compare_rs_exact_mismatch(EXPECTED_COMPARE_RS_EXACT) is None
assert compare_rs_exact_mismatch(EXPECTED_COMPARE_RS_EXACT+['tampered'])=='compare.rs'
assert compare_rs_exact_mismatch([])=='compare.rs'
print("exactness checks pass")
