"""Regression test (RE-001-node115-global-action-preflight-routing)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-node115-global-action-preflight-routing/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_VALIDATION_EXACT', 'validation_exact_mismatch', 'EXPECTED_SCOPE_CHECK_EXACT', 'scope_check_exact_mismatch', 'EXPECTED_HISTORY_AUDIT_EXACT', 'history_audit_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert validation_exact_mismatch(copy.deepcopy(EXPECTED_VALIDATION_EXACT)) is None
_bad=copy.deepcopy(EXPECTED_VALIDATION_EXACT)
_bad['__tamper__']=1 if isinstance(_bad,dict) else _bad.append('__tamper__')
assert validation_exact_mismatch(_bad)=='validation.json'
assert scope_check_exact_mismatch(copy.deepcopy(EXPECTED_SCOPE_CHECK_EXACT)) is None
_bad=copy.deepcopy(EXPECTED_SCOPE_CHECK_EXACT)
_bad['__tamper__']=1 if isinstance(_bad,dict) else _bad.append('__tamper__')
assert scope_check_exact_mismatch(_bad)=='scope-check.json'
assert history_audit_exact_mismatch(copy.deepcopy(EXPECTED_HISTORY_AUDIT_EXACT)) is None
_bad=copy.deepcopy(EXPECTED_HISTORY_AUDIT_EXACT)
_bad['__tamper__']=1 if isinstance(_bad,dict) else _bad.append('__tamper__')
assert history_audit_exact_mismatch(_bad)=='history-audit.json'
print("exactness checks pass")
