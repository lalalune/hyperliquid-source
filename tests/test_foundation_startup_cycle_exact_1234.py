"""Regression test (RE-001-foundation-startup-cycle-2a94e10)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-foundation-startup-cycle-2a94e10/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_PLAN_EXACT', 'plan_exact_mismatch', 'EXPECTED_CYCLE_EXACT', 'cycle_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert plan_exact_mismatch(copy.deepcopy(EXPECTED_PLAN_EXACT)) is None
_bad=copy.deepcopy(EXPECTED_PLAN_EXACT)
_bad['__tamper__']=1 if isinstance(_bad,dict) else _bad.append('__tamper__')
assert plan_exact_mismatch(_bad)=='plan.json'
assert cycle_exact_mismatch(EXPECTED_CYCLE_EXACT) is None
assert cycle_exact_mismatch(EXPECTED_CYCLE_EXACT+['tampered'])=='cycle.rs'
assert cycle_exact_mismatch([])=='cycle.rs'
print("exactness checks pass")
