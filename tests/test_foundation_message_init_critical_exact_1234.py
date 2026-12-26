"""Regression test (RE-001-node115-foundation-message-init/critical)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-node115-foundation-message-init/critical/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_NEGATIVE_EXACT', 'negative_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert negative_exact_mismatch(EXPECTED_NEGATIVE_EXACT) is None
assert negative_exact_mismatch(EXPECTED_NEGATIVE_EXACT+['tampered'])=='negative.log'
assert negative_exact_mismatch([])=='negative.log'
print("exactness checks pass")
