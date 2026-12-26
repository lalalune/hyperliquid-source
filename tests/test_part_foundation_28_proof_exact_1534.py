"""Regression test (research/work-items/RE-001-node115-part-foundation-28-proof)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-node115-part-foundation-28-proof/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_TESTS_LOG_EXACT', 'tests_log_exact_mismatch', 'EXPECTED_BASELINE_LOG_EXACT', 'baseline_log_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert tests_log_exact_mismatch(EXPECTED_TESTS_LOG_EXACT) is None
assert tests_log_exact_mismatch(EXPECTED_TESTS_LOG_EXACT+['tampered'])=='tests.log'
assert tests_log_exact_mismatch([])=='tests.log'
assert baseline_log_exact_mismatch(EXPECTED_BASELINE_LOG_EXACT) is None
assert baseline_log_exact_mismatch(EXPECTED_BASELINE_LOG_EXACT+['tampered'])=='baseline.log'
assert baseline_log_exact_mismatch([])=='baseline.log'
print("exactness checks pass")
