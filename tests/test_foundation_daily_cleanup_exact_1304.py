"""Regression test (research/work-items/RE-001-node115-foundation-daily-cleanup)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-node115-foundation-daily-cleanup/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_MAIN_EXACT', 'main_exact_mismatch', 'EXPECTED_VALIDATION_EXACT', 'validation_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert main_exact_mismatch(EXPECTED_MAIN_EXACT) is None
assert main_exact_mismatch(EXPECTED_MAIN_EXACT+['tampered'])=='main.rs'
assert main_exact_mismatch([])=='main.rs'
assert validation_exact_mismatch(EXPECTED_VALIDATION_EXACT) is None
assert validation_exact_mismatch(EXPECTED_VALIDATION_EXACT+['tampered'])=='validation.txt'
assert validation_exact_mismatch([])=='validation.txt'
print("exactness checks pass")
