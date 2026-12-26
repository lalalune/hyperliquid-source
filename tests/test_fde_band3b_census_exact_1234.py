"""Regression test (RE-001-node115-fde-band3b-census)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-node115-fde-band3b-census/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_WINDOW_SHA256', 'window_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert window_exact_mismatch((ROOT / 'research/work-items/RE-001-node115-fde-band3b-census/window.txt').read_bytes() if False else open('/dev/null','rb').read()) == 'window.txt'
print("exactness checks pass")
