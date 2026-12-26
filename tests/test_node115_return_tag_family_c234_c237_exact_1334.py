"""Regression test (RE-001-node115-return-tag-family-c234-c237)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-node115-return-tag-family-c234-c237/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_EVIDENCE_EXACT', 'evidence_exact_mismatch', 'EXPECTED_EXCERPTS_OBJDUMP_EXACT', 'excerpts_objdump_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert evidence_exact_mismatch(EXPECTED_EVIDENCE_EXACT) is None
assert evidence_exact_mismatch(EXPECTED_EVIDENCE_EXACT+['tampered'])=='EVIDENCE.md'
assert evidence_exact_mismatch([])=='EVIDENCE.md'
assert excerpts_objdump_exact_mismatch(EXPECTED_EXCERPTS_OBJDUMP_EXACT) is None
assert excerpts_objdump_exact_mismatch(EXPECTED_EXCERPTS_OBJDUMP_EXACT+['tampered'])=='excerpts.objdump.txt'
assert excerpts_objdump_exact_mismatch([])=='excerpts.objdump.txt'
print("exactness checks pass")
