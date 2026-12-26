"""Regression test (research/work-items/RE-001-i11363-tdata-complete)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-i11363-tdata-complete/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_LOCK_TLS_RS_EXACT', 'lock_tls_rs_exact_mismatch', 'EXPECTED_OFFLINE_LOG_EXACT', 'offline_log_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert lock_tls_rs_exact_mismatch(EXPECTED_LOCK_TLS_RS_EXACT) is None
assert lock_tls_rs_exact_mismatch(EXPECTED_LOCK_TLS_RS_EXACT+['tampered'])=='lock_tls.rs'
assert lock_tls_rs_exact_mismatch([])=='lock_tls.rs'
assert offline_log_exact_mismatch(EXPECTED_OFFLINE_LOG_EXACT) is None
assert offline_log_exact_mismatch(EXPECTED_OFFLINE_LOG_EXACT+['tampered'])=='offline.log'
assert offline_log_exact_mismatch([])=='offline.log'
print("exactness checks pass")
