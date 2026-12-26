"""Regression test (RE-001-ctr-rot13-provider-115)."""
import ast, copy
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-ctr-rot13-provider-115/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_RECORD_IDENTITY', 'records_identity_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert records_identity_mismatch(copy.deepcopy(EXPECTED_RECORD_IDENTITY)) is None
bad=copy.deepcopy(EXPECTED_RECORD_IDENTITY); bad['factory_0x5ff6a00']['registry_name'],bad['factory_0x5ff6d60']['registry_name']=bad['factory_0x5ff6d60']['registry_name'],bad['factory_0x5ff6a00']['registry_name']; assert records_identity_mismatch(bad) is not None
print("exactness checks pass")
