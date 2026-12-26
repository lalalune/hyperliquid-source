"""Regression test (RE-001-drain-append-527a0-115)."""
import ast, copy
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-drain-append-527a0-115/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_RECORDS', 'records_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert records_mismatch(copy.deepcopy(EXPECTED_RECORDS)) is None
bad=copy.deepcopy(EXPECTED_RECORDS); bad['consumers']['sites'][0]['site']='0x5d5ff38'; assert records_mismatch(bad) is not None
bad=copy.deepcopy(EXPECTED_RECORDS); bad['consumers']['tail_jumps']=1; assert records_mismatch(bad) is not None
print("exactness checks pass")
