"""Regression test (RE-001-node115-foundation-short-string-placement)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-node115-foundation-short-string-placement/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_LINKED_EXACT', 'linked_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert linked_exact_mismatch(EXPECTED_LINKED_EXACT) is None
assert linked_exact_mismatch(EXPECTED_LINKED_EXACT+['tampered'])=='linked.rs'
assert linked_exact_mismatch([])=='linked.rs'
print("exactness checks pass")
