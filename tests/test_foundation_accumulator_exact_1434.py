"""Regression test (research/work-items/RE-001-node115-foundation-accumulator)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-node115-foundation-accumulator/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_STREAMS_RS_EXACT', 'streams_rs_exact_mismatch', 'EXPECTED_AGG_LIB_RS_EXACT', 'agg_lib_rs_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert streams_rs_exact_mismatch(EXPECTED_STREAMS_RS_EXACT) is None
assert streams_rs_exact_mismatch(EXPECTED_STREAMS_RS_EXACT+['tampered'])=='streams.rs'
assert streams_rs_exact_mismatch([])=='streams.rs'
assert agg_lib_rs_exact_mismatch(EXPECTED_AGG_LIB_RS_EXACT) is None
assert agg_lib_rs_exact_mismatch(EXPECTED_AGG_LIB_RS_EXACT+['tampered'])=='agg-lib.rs'
assert agg_lib_rs_exact_mismatch([])=='agg-lib.rs'
print("exactness checks pass")
