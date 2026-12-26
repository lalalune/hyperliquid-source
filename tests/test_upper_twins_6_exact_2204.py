"""Regression test (research/work-items/RE-001-node115-upper-twins-6)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-node115-upper-twins-6/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_OFFLINE_LOG_EXACT', 'offline_log_exact_mismatch', 'EXPECTED_EDGES_JSON_SHA256', 'edges_json_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert offline_log_exact_mismatch(EXPECTED_OFFLINE_LOG_EXACT) is None
assert offline_log_exact_mismatch(EXPECTED_OFFLINE_LOG_EXACT+['tampered'])=='offline.log'
assert offline_log_exact_mismatch([])=='offline.log'
assert len(EXPECTED_EDGES_JSON_SHA256)==64 and all(c in '0123456789abcdef' for c in EXPECTED_EDGES_JSON_SHA256)
assert edges_json_exact_mismatch(b'tampered')=='edges.json'
assert edges_json_exact_mismatch(b'')=='edges.json'
print("exactness checks pass")
