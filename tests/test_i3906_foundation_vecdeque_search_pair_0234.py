"""Regression test (research/work-items/RE-001-i3906-foundation-vecdeque-search-pair)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-i3906-foundation-vecdeque-search-pair/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_EVIDENCE_MD_EXACT', 'evidence_md_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert evidence_md_exact_mismatch(EXPECTED_EVIDENCE_MD_EXACT) is None
assert evidence_md_exact_mismatch(EXPECTED_EVIDENCE_MD_EXACT+['tampered'])=='evidence.md'
assert evidence_md_exact_mismatch([])=='evidence.md'
print("exactness checks pass")
