"""Regression test (RE-001-i3906-a-entry-replacement)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-i3906-a-entry-replacement/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_CALLER_EXCERPT_EXACT', 'caller_excerpt_exact_mismatch', 'EXPECTED_SOURCE_EXACT', 'source_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert caller_excerpt_exact_mismatch(EXPECTED_CALLER_EXCERPT_EXACT) is None
assert caller_excerpt_exact_mismatch(EXPECTED_CALLER_EXCERPT_EXACT+['tampered'])=='caller-excerpt.asm'
assert caller_excerpt_exact_mismatch([])=='caller-excerpt.asm'
assert source_exact_mismatch(EXPECTED_SOURCE_EXACT) is None
assert source_exact_mismatch(EXPECTED_SOURCE_EXACT+['tampered'])=='source.asm'
assert source_exact_mismatch([])=='source.asm'
print("exactness checks pass")
