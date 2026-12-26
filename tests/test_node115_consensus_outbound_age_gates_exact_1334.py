"""Regression test (RE-001-node115-consensus-outbound-age-gates)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-node115-consensus-outbound-age-gates/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_HISTORY_AUDIT_EXACT', 'history_audit_exact_mismatch', 'EXPECTED_VALIDATION_EXACT', 'validation_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert history_audit_exact_mismatch(copy.deepcopy(EXPECTED_HISTORY_AUDIT_EXACT)) is None
bad=copy.deepcopy(EXPECTED_HISTORY_AUDIT_EXACT)
if isinstance(bad,dict): bad['__tamper__']=1
elif isinstance(bad,list): bad.append('tampered')
else: bad='tampered'
assert history_audit_exact_mismatch(bad)=='history-audit.json'
assert validation_exact_mismatch(copy.deepcopy(EXPECTED_VALIDATION_EXACT)) is None
bad=copy.deepcopy(EXPECTED_VALIDATION_EXACT)
if isinstance(bad,dict): bad['__tamper__']=1
elif isinstance(bad,list): bad.append('tampered')
else: bad='tampered'
assert validation_exact_mismatch(bad)=='validation.json'
print("exactness checks pass")
