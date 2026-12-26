"""Regression test (research/work-items/RE-001-node115-foundation-blocking-handoff)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-node115-foundation-blocking-handoff/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_DRIVER_RS_EXACT', 'driver_rs_exact_mismatch', 'EXPECTED_VALIDATION_TXT_EXACT', 'validation_txt_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert driver_rs_exact_mismatch(EXPECTED_DRIVER_RS_EXACT) is None
assert driver_rs_exact_mismatch(EXPECTED_DRIVER_RS_EXACT+['tampered'])=='driver.rs'
assert driver_rs_exact_mismatch([])=='driver.rs'
assert validation_txt_exact_mismatch(EXPECTED_VALIDATION_TXT_EXACT) is None
assert validation_txt_exact_mismatch(EXPECTED_VALIDATION_TXT_EXACT+['tampered'])=='validation.txt'
assert validation_txt_exact_mismatch([])=='validation.txt'
print("exactness checks pass")
