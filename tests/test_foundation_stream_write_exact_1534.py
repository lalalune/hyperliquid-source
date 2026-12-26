"""Regression test (research/work-items/RE-001-node115-foundation-stream-write)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-node115-foundation-stream-write/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_SUPPORT_RS_EXACT', 'support_rs_exact_mismatch', 'EXPECTED_MAIN_RS_EXACT', 'main_rs_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert support_rs_exact_mismatch(EXPECTED_SUPPORT_RS_EXACT) is None
assert support_rs_exact_mismatch(EXPECTED_SUPPORT_RS_EXACT+['tampered'])=='support.rs'
assert support_rs_exact_mismatch([])=='support.rs'
assert main_rs_exact_mismatch(EXPECTED_MAIN_RS_EXACT) is None
assert main_rs_exact_mismatch(EXPECTED_MAIN_RS_EXACT+['tampered'])=='main.rs'
assert main_rs_exact_mismatch([])=='main.rs'
print("exactness checks pass")
