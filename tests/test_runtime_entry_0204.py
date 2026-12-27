"""Regression test (research/work-items/RE-001-runtime-entry-115)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-runtime-entry-115/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_CALLBACK_DIRECT_GNU_TXT_EXACT', 'callback_direct_gnu_txt_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert callback_direct_gnu_txt_exact_mismatch(EXPECTED_CALLBACK_DIRECT_GNU_TXT_EXACT) is None
assert callback_direct_gnu_txt_exact_mismatch(EXPECTED_CALLBACK_DIRECT_GNU_TXT_EXACT+['tampered'])=='callback_direct.gnu.txt'
assert callback_direct_gnu_txt_exact_mismatch([])=='callback_direct.gnu.txt'
print("exactness checks pass")
