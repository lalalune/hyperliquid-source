"""Regression test (research/work-items/RE-001-node115-foundation-lock-shared)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-node115-foundation-lock-shared/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_SHARED_EXACT', 'shared_exact_mismatch', 'EXPECTED_VALIDATION_EXACT', 'validation_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert shared_exact_mismatch(EXPECTED_SHARED_EXACT) is None
assert shared_exact_mismatch(EXPECTED_SHARED_EXACT+['tampered'])=='shared.rs'
assert shared_exact_mismatch([])=='shared.rs'
assert validation_exact_mismatch(EXPECTED_VALIDATION_EXACT) is None
assert validation_exact_mismatch(EXPECTED_VALIDATION_EXACT+['tampered'])=='validation.txt'
assert validation_exact_mismatch([])=='validation.txt'
print("exactness checks pass")
