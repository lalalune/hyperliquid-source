"""Regression test (RE-001-chunked-array-teardown-triplet-5a200-115)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-chunked-array-teardown-triplet-5a200-115/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_RECORDS_EXACT', 'records_exact_mismatch', 'EXPECTED_RELOCATIONS_EXACT', 'relocations_exact_mismatch', 'EXPECTED_CALLERS_EXACT', 'callers_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert records_exact_mismatch(copy.deepcopy(EXPECTED_RECORDS_EXACT)) is None
_bad=copy.deepcopy(EXPECTED_RECORDS_EXACT)
_bad['__tamper__']=1 if isinstance(_bad,dict) else _bad.append('__tamper__')
assert records_exact_mismatch(_bad)=='records.json'
assert relocations_exact_mismatch(EXPECTED_RELOCATIONS_EXACT) is None
assert relocations_exact_mismatch(EXPECTED_RELOCATIONS_EXACT+['tampered'])=='relocations.txt'
assert relocations_exact_mismatch([])=='relocations.txt'
assert callers_exact_mismatch(EXPECTED_CALLERS_EXACT) is None
assert callers_exact_mismatch(EXPECTED_CALLERS_EXACT+['tampered'])=='callers.tsv'
assert callers_exact_mismatch([])=='callers.tsv'
print("exactness checks pass")
