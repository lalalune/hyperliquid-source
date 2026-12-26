"""Regression test (RE-001-async-release-destructor-layouts-115)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-async-release-destructor-layouts-115/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_SPEC_EXACT', 'spec_exact_mismatch', 'EXPECTED_VALIDATION_EXACT', 'validation_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert spec_exact_mismatch(copy.deepcopy(EXPECTED_SPEC_EXACT)) is None
_bad=copy.deepcopy(EXPECTED_SPEC_EXACT)
_bad['__tamper__']=1 if isinstance(_bad,dict) else _bad.append('__tamper__')
assert spec_exact_mismatch(_bad)=='spec.json'
assert validation_exact_mismatch(EXPECTED_VALIDATION_EXACT) is None
assert validation_exact_mismatch(EXPECTED_VALIDATION_EXACT+['tampered'])=='validation.md'
assert validation_exact_mismatch([])=='validation.md'
print("exactness checks pass")
