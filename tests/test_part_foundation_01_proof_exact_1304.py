"""Regression test (research/work-items/RE-001-node115-part-foundation-01-proof)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-node115-part-foundation-01-proof/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_INITIAL_MISMATCH_EXACT', 'initial_mismatch_exact_mismatch', 'EXPECTED_OFFLINE_EXACT', 'offline_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert initial_mismatch_exact_mismatch(EXPECTED_INITIAL_MISMATCH_EXACT) is None
assert initial_mismatch_exact_mismatch(EXPECTED_INITIAL_MISMATCH_EXACT+['tampered'])=='initial-mismatch.txt'
assert initial_mismatch_exact_mismatch([])=='initial-mismatch.txt'
assert offline_exact_mismatch(EXPECTED_OFFLINE_EXACT) is None
assert offline_exact_mismatch(EXPECTED_OFFLINE_EXACT+['tampered'])=='offline.txt'
assert offline_exact_mismatch([])=='offline.txt'
print("exactness checks pass")
