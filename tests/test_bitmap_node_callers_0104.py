"""Regression test (research/work-items/RE-001-bitmap-node-callers-115)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-bitmap-node-callers-115/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_CTOR_60F4A00_OBJDUMP_TXT_SHA256', 'ctor_60f4a00_objdump_txt_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert len(EXPECTED_CTOR_60F4A00_OBJDUMP_TXT_SHA256)==64 and all(c in '0123456789abcdef' for c in EXPECTED_CTOR_60F4A00_OBJDUMP_TXT_SHA256)
assert ctor_60f4a00_objdump_txt_exact_mismatch(b'tampered')=='ctor-60f4a00.objdump.txt'
assert ctor_60f4a00_objdump_txt_exact_mismatch(b'')=='ctor-60f4a00.objdump.txt'
print("exactness checks pass")
