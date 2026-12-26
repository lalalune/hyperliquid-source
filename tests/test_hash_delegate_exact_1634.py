"""Regression test (research/work-items/RE-001-hash-delegate-c3230-115)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-hash-delegate-c3230-115/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_CALLERS_TSV_EXACT', 'callers_tsv_exact_mismatch', 'EXPECTED_RELOCATIONS_TXT_EXACT', 'relocations_txt_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert callers_tsv_exact_mismatch(EXPECTED_CALLERS_TSV_EXACT) is None
assert callers_tsv_exact_mismatch(EXPECTED_CALLERS_TSV_EXACT+['tampered'])=='callers.tsv'
assert callers_tsv_exact_mismatch([])=='callers.tsv'
assert relocations_txt_exact_mismatch(EXPECTED_RELOCATIONS_TXT_EXACT) is None
assert relocations_txt_exact_mismatch(EXPECTED_RELOCATIONS_TXT_EXACT+['tampered'])=='relocations.txt'
assert relocations_txt_exact_mismatch([])=='relocations.txt'
print("exactness checks pass")
