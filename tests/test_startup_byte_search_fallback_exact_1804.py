"""Regression test (research/work-items/RE-001-startup-byte-search-fallback-115)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-startup-byte-search-fallback-115/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_F_16818B0_GNU_TXT_EXACT', 'f_16818b0_gnu_txt_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert f_16818b0_gnu_txt_exact_mismatch(EXPECTED_F_16818B0_GNU_TXT_EXACT) is None
assert f_16818b0_gnu_txt_exact_mismatch(EXPECTED_F_16818B0_GNU_TXT_EXACT+['tampered'])=='16818b0.gnu.txt'
assert f_16818b0_gnu_txt_exact_mismatch([])=='16818b0.gnu.txt'
print("exactness checks pass")
