"""Regression test (RE-001-i3925-lower-subaccount-address-ser)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-i3925-lower-subaccount-address-ser/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_CHECKS_EXACT', 'checks_exact_mismatch', 'EXPECTED_HELPER_EXACT', 'helper_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert checks_exact_mismatch(EXPECTED_CHECKS_EXACT) is None
assert checks_exact_mismatch(EXPECTED_CHECKS_EXACT+['tampered'])=='checks.log'
assert checks_exact_mismatch([])=='checks.log'
assert helper_exact_mismatch(EXPECTED_HELPER_EXACT) is None
assert helper_exact_mismatch(EXPECTED_HELPER_EXACT+['tampered'])=='helper.asm'
assert helper_exact_mismatch([])=='helper.asm'
print("exactness checks pass")
