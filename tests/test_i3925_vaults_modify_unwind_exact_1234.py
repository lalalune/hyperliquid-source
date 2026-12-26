"""Regression test (RE-001-i3925-vaults-modify-unwind)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-i3925-vaults-modify-unwind/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_PROBE_EXACT', 'probe_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert probe_exact_mismatch(EXPECTED_PROBE_EXACT) is None
assert probe_exact_mismatch(EXPECTED_PROBE_EXACT+['tampered'])=='probe.rs'
assert probe_exact_mismatch([])=='probe.rs'
print("exactness checks pass")
