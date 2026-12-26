"""Regression test (RE-001-node115-transaction-sequence-registration)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-node115-transaction-sequence-registration/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_OBLIGATIONS_EXACT', 'obligations_exact_mismatch', 'EXPECTED_CONTROLS_EXACT', 'controls_exact_mismatch', 'EXPECTED_RELATIONS_EXACT', 'relations_exact_mismatch', 'EXPECTED_VALIDATION_EXACT', 'validation_exact_mismatch', 'EXPECTED_SCOPE_CHECK_EXACT', 'scope_check_exact_mismatch', 'EXPECTED_HISTORY_AUDIT_EXACT', 'history_audit_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert obligations_exact_mismatch(copy.deepcopy(EXPECTED_OBLIGATIONS_EXACT)) is None
bad=copy.deepcopy(EXPECTED_OBLIGATIONS_EXACT); bad['__tamper__']=1 if isinstance(bad,dict) else bad.append('tampered'); assert obligations_exact_mismatch(bad)=='obligations.json'
assert controls_exact_mismatch(copy.deepcopy(EXPECTED_CONTROLS_EXACT)) is None
bad=copy.deepcopy(EXPECTED_CONTROLS_EXACT); bad['__tamper__']=1 if isinstance(bad,dict) else bad.append('tampered'); assert controls_exact_mismatch(bad)=='controls.json'
assert relations_exact_mismatch(copy.deepcopy(EXPECTED_RELATIONS_EXACT)) is None
bad=copy.deepcopy(EXPECTED_RELATIONS_EXACT); bad['__tamper__']=1 if isinstance(bad,dict) else bad.append('tampered'); assert relations_exact_mismatch(bad)=='relations.json'
assert validation_exact_mismatch(copy.deepcopy(EXPECTED_VALIDATION_EXACT)) is None
bad=copy.deepcopy(EXPECTED_VALIDATION_EXACT); bad['__tamper__']=1 if isinstance(bad,dict) else bad.append('tampered'); assert validation_exact_mismatch(bad)=='validation.json'
assert scope_check_exact_mismatch(copy.deepcopy(EXPECTED_SCOPE_CHECK_EXACT)) is None
bad=copy.deepcopy(EXPECTED_SCOPE_CHECK_EXACT); bad['__tamper__']=1 if isinstance(bad,dict) else bad.append('tampered'); assert scope_check_exact_mismatch(bad)=='scope-check.json'
assert history_audit_exact_mismatch(copy.deepcopy(EXPECTED_HISTORY_AUDIT_EXACT)) is None
bad=copy.deepcopy(EXPECTED_HISTORY_AUDIT_EXACT); bad['__tamper__']=1 if isinstance(bad,dict) else bad.append('tampered'); assert history_audit_exact_mismatch(bad)=='history-audit.json'
print("exactness checks pass")
