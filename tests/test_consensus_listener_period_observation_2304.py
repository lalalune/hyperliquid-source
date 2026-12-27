"""Regression test (research/work-items/RE-001-consensus-listener-period-observation-115)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-consensus-listener-period-observation-115/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_F_5617FC0_GNU_TXT_SHA256', 'f_5617fc0_gnu_txt_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert len(EXPECTED_F_5617FC0_GNU_TXT_SHA256)==64 and all(c in '0123456789abcdef' for c in EXPECTED_F_5617FC0_GNU_TXT_SHA256)
assert f_5617fc0_gnu_txt_exact_mismatch(b'tampered')=='5617fc0.gnu.txt'
assert f_5617fc0_gnu_txt_exact_mismatch(b'')=='5617fc0.gnu.txt'
print("exactness checks pass")
