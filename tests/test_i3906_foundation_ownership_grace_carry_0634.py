"""Regression test (research/work-items/RE-001-i3906-foundation-ownership-grace-carry)."""
import ast, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-i3906-foundation-ownership-grace-carry/check.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_README_MD_EXACT', 'readme_md_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'check.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"check.py lacks exactness helper: {missing}")
globals().update(ns)
assert readme_md_exact_mismatch(EXPECTED_README_MD_EXACT) is None
assert readme_md_exact_mismatch(EXPECTED_README_MD_EXACT+['tampered'])=='README.md'
assert readme_md_exact_mismatch([])=='README.md'
print("exactness checks pass")
