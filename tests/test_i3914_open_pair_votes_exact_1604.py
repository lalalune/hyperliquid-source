"""Regression test (research/work-items/RE-001-i3914-open-pair-votes-4351a50)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-i3914-open-pair-votes-4351a50/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_CARGO_LOCK_EXACT', 'cargo_lock_exact_mismatch', 'EXPECTED_CARGO_TOML_EXACT', 'cargo_toml_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert cargo_lock_exact_mismatch(EXPECTED_CARGO_LOCK_EXACT) is None
assert cargo_lock_exact_mismatch(EXPECTED_CARGO_LOCK_EXACT+['tampered'])=='Cargo.lock'
assert cargo_lock_exact_mismatch([])=='Cargo.lock'
assert cargo_toml_exact_mismatch(EXPECTED_CARGO_TOML_EXACT) is None
assert cargo_toml_exact_mismatch(EXPECTED_CARGO_TOML_EXACT+['tampered'])=='Cargo.toml'
assert cargo_toml_exact_mismatch([])=='Cargo.toml'
print("exactness checks pass")
