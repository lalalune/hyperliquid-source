"""Regression test (RE-001-agent-tree-inserts)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-agent-tree-inserts/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_ALLOCATOR_SHA256', 'allocator_exact_mismatch', 'EXPECTED_GROWTH_RECORDS_SHA256', 'growth_records_exact_mismatch', 'EXPECTED_REHASH_SHA256', 'rehash_exact_mismatch', 'EXPECTED_VACANT_SHA256', 'vacant_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert len(EXPECTED_ALLOCATOR_SHA256)==64
assert allocator_exact_mismatch(b'tampered')=='allocator.json'
assert allocator_exact_mismatch(b'')=='allocator.json'
assert len(EXPECTED_GROWTH_RECORDS_SHA256)==64
assert growth_records_exact_mismatch(b'tampered')=='growth-records.json'
assert growth_records_exact_mismatch(b'')=='growth-records.json'
assert len(EXPECTED_REHASH_SHA256)==64
assert rehash_exact_mismatch(b'tampered')=='rehash.json'
assert rehash_exact_mismatch(b'')=='rehash.json'
assert len(EXPECTED_VACANT_SHA256)==64
assert vacant_exact_mismatch(b'tampered')=='vacant.json'
assert vacant_exact_mismatch(b'')=='vacant.json'
print("exactness checks pass")
