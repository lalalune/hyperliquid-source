"""Regression test (RE-001-node115-upper-twins-9)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-node115-upper-twins-9/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_COMPARISON_EXACT', 'comparison_exact_mismatch', 'EXPECTED_TWINS_EXACT', 'twins_exact_mismatch', 'EXPECTED_EDGES_EXACT', 'edges_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert comparison_exact_mismatch(copy.deepcopy(EXPECTED_COMPARISON_EXACT)) is None
bad=copy.deepcopy(EXPECTED_COMPARISON_EXACT)
if isinstance(bad,dict): bad['__tamper__']=1
else: bad.append('tampered')
assert comparison_exact_mismatch(bad)=='comparison.json'
assert twins_exact_mismatch(copy.deepcopy(EXPECTED_TWINS_EXACT)) is None
bad=copy.deepcopy(EXPECTED_TWINS_EXACT)
if isinstance(bad,dict): bad['__tamper__']=1
else: bad.append('tampered')
assert twins_exact_mismatch(bad)=='twins.json'
assert edges_exact_mismatch(copy.deepcopy(EXPECTED_EDGES_EXACT)) is None
bad=copy.deepcopy(EXPECTED_EDGES_EXACT)
if isinstance(bad,dict): bad['__tamper__']=1
else: bad.append('tampered')
assert edges_exact_mismatch(bad)=='edges.json'
print("exactness checks pass")
