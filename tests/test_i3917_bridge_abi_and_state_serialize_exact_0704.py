"""Regression test (research/work-items/RE-001-i3917-bridge-abi-and-state-serialize)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-i3917-bridge-abi-and-state-serialize/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_RECORDS_JSON_SHA256', 'records_json_exact_mismatch', 'EXPECTED_BODIES_BIN_SHA256', 'bodies_bin_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert len(EXPECTED_RECORDS_JSON_SHA256)==64 and all(c in '0123456789abcdef' for c in EXPECTED_RECORDS_JSON_SHA256)
assert records_json_exact_mismatch(b'tampered')=='records.json'
assert records_json_exact_mismatch(b'')=='records.json'
assert len(EXPECTED_BODIES_BIN_SHA256)==64 and all(c in '0123456789abcdef' for c in EXPECTED_BODIES_BIN_SHA256)
assert bodies_bin_exact_mismatch(b'tampered')=='bodies.bin'
assert bodies_bin_exact_mismatch(b'')=='bodies.bin'
print("exactness checks pass")
