"""Regression test (research/work-items/RE-001-optiontypeinfo-mismatches-115)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-optiontypeinfo-mismatches-115/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_RELOCATIONS_EXACT', 'relocations_exact_mismatch', 'EXPECTED_RECORD_DTOR_5D3F950_OBJDUMP_EXACT', 'record_dtor_5d3f950_objdump_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert relocations_exact_mismatch(EXPECTED_RELOCATIONS_EXACT) is None
assert relocations_exact_mismatch(EXPECTED_RELOCATIONS_EXACT+['tampered'])=='relocations.txt'
assert relocations_exact_mismatch([])=='relocations.txt'
assert record_dtor_5d3f950_objdump_exact_mismatch(EXPECTED_RECORD_DTOR_5D3F950_OBJDUMP_EXACT) is None
assert record_dtor_5d3f950_objdump_exact_mismatch(EXPECTED_RECORD_DTOR_5D3F950_OBJDUMP_EXACT+['tampered'])=='record-dtor-5d3f950.objdump.txt'
assert record_dtor_5d3f950_objdump_exact_mismatch([])=='record-dtor-5d3f950.objdump.txt'
print("exactness checks pass")
