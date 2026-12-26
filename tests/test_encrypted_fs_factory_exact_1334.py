"""Regression test (research/work-items/RE-001-encrypted-fs-factory-115)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-encrypted-fs-factory-115/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_MAPS_EXACT', 'maps_exact_mismatch', 'EXPECTED_FN_5FEF930_OBJDUMP_EXACT', 'fn_5fef930_objdump_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert maps_exact_mismatch(EXPECTED_MAPS_EXACT) is None
assert maps_exact_mismatch(EXPECTED_MAPS_EXACT+['tampered'])=='maps.tsv'
assert maps_exact_mismatch([])=='maps.tsv'
assert fn_5fef930_objdump_exact_mismatch(EXPECTED_FN_5FEF930_OBJDUMP_EXACT) is None
assert fn_5fef930_objdump_exact_mismatch(EXPECTED_FN_5FEF930_OBJDUMP_EXACT+['tampered'])=='fn-5fef930.objdump.txt'
assert fn_5fef930_objdump_exact_mismatch([])=='fn-5fef930.objdump.txt'
print("exactness checks pass")
