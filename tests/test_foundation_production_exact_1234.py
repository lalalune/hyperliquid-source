"""Regression test (RE-001-node115-foundation-production)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-node115-foundation-production/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_VALIDATION_EXACT', 'validation_exact_mismatch', 'EXPECTED_DRIVER_EXACT', 'driver_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert validation_exact_mismatch(EXPECTED_VALIDATION_EXACT) is None
assert validation_exact_mismatch(EXPECTED_VALIDATION_EXACT+['tampered'])=='validation.txt'
assert validation_exact_mismatch([])=='validation.txt'
assert driver_exact_mismatch(EXPECTED_DRIVER_EXACT) is None
assert driver_exact_mismatch(EXPECTED_DRIVER_EXACT+['tampered'])=='driver.rs'
assert driver_exact_mismatch([])=='driver.rs'
print("exactness checks pass")
