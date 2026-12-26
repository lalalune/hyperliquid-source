"""Regression test (research/work-items/RE-001-node115-part-vaults-06-proof)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-node115-part-vaults-06-proof/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_BEFORE_INTEGRATION_LOG_EXACT', 'before_integration_log_exact_mismatch', 'EXPECTED_OFFLINE_LOG_EXACT', 'offline_log_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert before_integration_log_exact_mismatch(EXPECTED_BEFORE_INTEGRATION_LOG_EXACT) is None
assert before_integration_log_exact_mismatch(EXPECTED_BEFORE_INTEGRATION_LOG_EXACT+['tampered'])=='before-integration.log'
assert before_integration_log_exact_mismatch([])=='before-integration.log'
assert offline_log_exact_mismatch(EXPECTED_OFFLINE_LOG_EXACT) is None
assert offline_log_exact_mismatch(EXPECTED_OFFLINE_LOG_EXACT+['tampered'])=='offline.log'
assert offline_log_exact_mismatch([])=='offline.log'
print("exactness checks pass")
