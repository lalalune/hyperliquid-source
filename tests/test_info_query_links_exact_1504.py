"""Regression test (research/work-items/RE-001-node115-integration-20261217/info-query-links)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-node115-integration-20261217/info-query-links/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_VERIFIED_TXT_EXACT', 'verified_txt_exact_mismatch', 'EXPECTED_PROBE_RS_EXACT', 'probe_rs_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert verified_txt_exact_mismatch(EXPECTED_VERIFIED_TXT_EXACT) is None
assert verified_txt_exact_mismatch(EXPECTED_VERIFIED_TXT_EXACT+['tampered'])=='verified.txt'
assert verified_txt_exact_mismatch([])=='verified.txt'
assert probe_rs_exact_mismatch(EXPECTED_PROBE_RS_EXACT) is None
assert probe_rs_exact_mismatch(EXPECTED_PROBE_RS_EXACT+['tampered'])=='probe.rs'
assert probe_rs_exact_mismatch([])=='probe.rs'
print("exactness checks pass")
