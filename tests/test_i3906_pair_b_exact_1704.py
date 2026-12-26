"""Regression test (research/work-items/RE-001-node115-i3906-pair-b)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-node115-i3906-pair-b/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_INPUTS_SHA256_EXACT', 'inputs_sha256_exact_mismatch', 'EXPECTED_VALIDATION_LOG_EXACT', 'validation_log_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert inputs_sha256_exact_mismatch(EXPECTED_INPUTS_SHA256_EXACT) is None
assert inputs_sha256_exact_mismatch(EXPECTED_INPUTS_SHA256_EXACT+['tampered'])=='inputs.sha256'
assert inputs_sha256_exact_mismatch([])=='inputs.sha256'
assert validation_log_exact_mismatch(EXPECTED_VALIDATION_LOG_EXACT) is None
assert validation_log_exact_mismatch(EXPECTED_VALIDATION_LOG_EXACT+['tampered'])=='validation.log'
assert validation_log_exact_mismatch([])=='validation.log'
print("exactness checks pass")
