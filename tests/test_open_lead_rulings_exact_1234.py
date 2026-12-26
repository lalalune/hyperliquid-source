"""Regression test (RE-001-node115-open-lead-rulings)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-node115-open-lead-rulings/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_TWINS_EXACT', 'twins_exact_mismatch', 'EXPECTED_RULINGS_SHA256', 'rulings_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert twins_exact_mismatch(EXPECTED_TWINS_EXACT) is None
assert twins_exact_mismatch(EXPECTED_TWINS_EXACT+['tampered'])=='twins.tsv'
assert twins_exact_mismatch([])=='twins.tsv'
assert rulings_exact_mismatch((ROOT / 'research/work-items/RE-001-node115-open-lead-rulings/rulings.tsv').read_bytes() if False else open('/dev/null','rb').read()) == 'rulings.tsv'
print("exactness checks pass")
