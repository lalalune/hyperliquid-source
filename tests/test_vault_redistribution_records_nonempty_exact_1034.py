"""Regression test (RE-001-node115-vault-redistribution)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-node115-vault-redistribution/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_RECORDS', '_records_sha', 'records_summary', 'records_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert records_mismatch(copy.deepcopy(EXPECTED_RECORDS)) is None
bad=copy.deepcopy(EXPECTED_RECORDS); bad['windows']=[]; bad['facts']=0; bad['controls']=0; assert records_mismatch(bad)=='records.json'
assert records_mismatch(records_summary({'windows':[],'facts':[],'controls':[]}))=='records.json'
print("exactness checks pass")
