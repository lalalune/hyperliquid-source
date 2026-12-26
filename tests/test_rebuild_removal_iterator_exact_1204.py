"""Regression test (RE-001-i3906-foundation-rebuild-removal-iterator)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-i3906-foundation-rebuild-removal-iterator/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_PROVENANCE_EXACT', 'provenance_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert provenance_exact_mismatch(copy.deepcopy(EXPECTED_PROVENANCE_EXACT)) is None
bad=copy.deepcopy(EXPECTED_PROVENANCE_EXACT); bad['__tamper__']=1 if isinstance(bad,dict) else bad.append('tampered'); assert provenance_exact_mismatch(bad)=='provenance.json'
print("exactness checks pass")
