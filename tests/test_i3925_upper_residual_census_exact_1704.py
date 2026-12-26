"""Regression test (research/work-items/RE-001-i3925-upper-residual-census)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-i3925-upper-residual-census/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_STALE_SNAPSHOT_NEGATIVE_LOG_EXACT', 'stale_snapshot_negative_log_exact_mismatch', 'EXPECTED_REPRODUCE_LOG_EXACT', 'reproduce_log_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert stale_snapshot_negative_log_exact_mismatch(EXPECTED_STALE_SNAPSHOT_NEGATIVE_LOG_EXACT) is None
assert stale_snapshot_negative_log_exact_mismatch(EXPECTED_STALE_SNAPSHOT_NEGATIVE_LOG_EXACT+['tampered'])=='stale-snapshot-negative.log'
assert stale_snapshot_negative_log_exact_mismatch([])=='stale-snapshot-negative.log'
assert reproduce_log_exact_mismatch(EXPECTED_REPRODUCE_LOG_EXACT) is None
assert reproduce_log_exact_mismatch(EXPECTED_REPRODUCE_LOG_EXACT+['tampered'])=='reproduce.log'
assert reproduce_log_exact_mismatch([])=='reproduce.log'
print("exactness checks pass")
