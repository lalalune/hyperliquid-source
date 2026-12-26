"""Regression test (research/work-items/RE-001-node115-part-foundation-31-proof)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-node115-part-foundation-31-proof/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_TESTS_TXT_EXACT', 'tests_txt_exact_mismatch', 'EXPECTED_OFFLINE_TXT_EXACT', 'offline_txt_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert tests_txt_exact_mismatch(EXPECTED_TESTS_TXT_EXACT) is None
assert tests_txt_exact_mismatch(EXPECTED_TESTS_TXT_EXACT+['tampered'])=='tests.txt'
assert tests_txt_exact_mismatch([])=='tests.txt'
assert offline_txt_exact_mismatch(EXPECTED_OFFLINE_TXT_EXACT) is None
assert offline_txt_exact_mismatch(EXPECTED_OFFLINE_TXT_EXACT+['tampered'])=='offline.txt'
assert offline_txt_exact_mismatch([])=='offline.txt'
print("exactness checks pass")
