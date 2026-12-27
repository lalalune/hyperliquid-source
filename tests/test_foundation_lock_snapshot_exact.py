"""Regression test for the packet verifier exact-validation.txt check."""
import ast, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-foundation-lock-snapshot'
SOURCE = (PACKET / 'verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_VALIDATION_EXACT', 'exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
committed = (PACKET / 'validation.txt').read_text().splitlines()
assert exact_mismatch(committed) is None
assert exact_mismatch(committed + ['tampered']) == 'validation.txt'
assert exact_mismatch([]) == 'validation.txt'
# A truncated evidence file must fail the exact check.
assert exact_mismatch(committed[:-1]) == 'validation.txt'
print("exactness checks pass")
