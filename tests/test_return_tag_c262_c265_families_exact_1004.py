"""Regression test (RE-001-node115-return-tag-family-c262-c265)."""
import ast, copy
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-node115-return-tag-family-c262-c265/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_FAMILIES', 'families_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert families_mismatch(copy.deepcopy(EXPECTED_FAMILIES)) is None
bad=copy.deepcopy(EXPECTED_FAMILIES); bad[1]=copy.deepcopy(bad[0]); assert families_mismatch(bad) is not None
bad=copy.deepcopy(EXPECTED_FAMILIES); bad[0]['id'],bad[1]['id']=bad[1]['id'],bad[0]['id']; assert families_mismatch(bad) is not None
print("exactness checks pass")
