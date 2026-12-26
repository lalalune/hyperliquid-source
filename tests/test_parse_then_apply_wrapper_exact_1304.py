"""Regression test (research/work-items/RE-001-parse-then-apply-wrapper-115)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-parse-then-apply-wrapper-115/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_SHARED_HELPER_COUNTS_EXACT', 'shared_helper_counts_exact_mismatch', 'EXPECTED_FRAMES_EXACT', 'frames_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert shared_helper_counts_exact_mismatch(EXPECTED_SHARED_HELPER_COUNTS_EXACT) is None
assert shared_helper_counts_exact_mismatch(EXPECTED_SHARED_HELPER_COUNTS_EXACT+['tampered'])=='shared-helper-counts.tsv'
assert shared_helper_counts_exact_mismatch([])=='shared-helper-counts.tsv'
assert frames_exact_mismatch(EXPECTED_FRAMES_EXACT) is None
assert frames_exact_mismatch(EXPECTED_FRAMES_EXACT+['tampered'])=='frames.txt'
assert frames_exact_mismatch([])=='frames.txt'
print("exactness checks pass")
