"""Regression test (RE-001-node115-thread-monitor-step-observer)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-node115-thread-monitor-step-observer/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_CASES_EXACT', 'cases_exact_mismatch', 'EXPECTED_FORMS_EXACT', 'forms_exact_mismatch', 'EXPECTED_OFFLINE_EXACT', 'offline_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert cases_exact_mismatch(copy.deepcopy(EXPECTED_CASES_EXACT)) is None
bad=copy.deepcopy(EXPECTED_CASES_EXACT)
if isinstance(bad,dict): bad['__tamper__']=1
elif isinstance(bad,list): bad.append('tampered')
else: bad='tampered'
assert cases_exact_mismatch(bad)=='cases.json'
assert forms_exact_mismatch(EXPECTED_FORMS_EXACT) is None
assert forms_exact_mismatch(EXPECTED_FORMS_EXACT+['tampered'])=='forms.log'
assert forms_exact_mismatch([])=='forms.log'
assert offline_exact_mismatch(EXPECTED_OFFLINE_EXACT) is None
assert offline_exact_mismatch(EXPECTED_OFFLINE_EXACT+['tampered'])=='offline.log'
assert offline_exact_mismatch([])=='offline.log'
print("exactness checks pass")
