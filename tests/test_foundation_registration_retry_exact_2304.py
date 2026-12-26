"""Regression test (research/work-items/RE-001-node115-foundation-registration-retry)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-node115-foundation-registration-retry/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_CLOCK_RS_EXACT', 'clock_rs_exact_mismatch', 'EXPECTED_GENERATOR_RS_EXACT', 'generator_rs_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert clock_rs_exact_mismatch(EXPECTED_CLOCK_RS_EXACT) is None
assert clock_rs_exact_mismatch(EXPECTED_CLOCK_RS_EXACT+['tampered'])=='clock.rs'
assert clock_rs_exact_mismatch([])=='clock.rs'
assert generator_rs_exact_mismatch(EXPECTED_GENERATOR_RS_EXACT) is None
assert generator_rs_exact_mismatch(EXPECTED_GENERATOR_RS_EXACT+['tampered'])=='generator.rs'
assert generator_rs_exact_mismatch([])=='generator.rs'
print("exactness checks pass")
