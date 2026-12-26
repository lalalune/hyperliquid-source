"""Regression test (research/work-items/RE-001-node115-crit-msg-state-configure)."""
import ast, copy, hashlib, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-node115-crit-msg-state-configure/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_STR_DISPLAY_LLVM_EXACT', 'str_display_llvm_exact_mismatch', 'EXPECTED_STRING_DISPLAY_LLVM_EXACT', 'string_display_llvm_exact_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want for t in getattr(n, 'targets', [])))]
ns = {'hashlib': hashlib, 'json': json}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
globals().update(ns)
assert str_display_llvm_exact_mismatch(EXPECTED_STR_DISPLAY_LLVM_EXACT) is None
assert str_display_llvm_exact_mismatch(EXPECTED_STR_DISPLAY_LLVM_EXACT+['tampered'])=='str_display.llvm.txt'
assert str_display_llvm_exact_mismatch([])=='str_display.llvm.txt'
assert string_display_llvm_exact_mismatch(EXPECTED_STRING_DISPLAY_LLVM_EXACT) is None
assert string_display_llvm_exact_mismatch(EXPECTED_STRING_DISPLAY_LLVM_EXACT+['tampered'])=='string_display.llvm.txt'
assert string_display_llvm_exact_mismatch([])=='string_display.llvm.txt'
print("exactness checks pass")
